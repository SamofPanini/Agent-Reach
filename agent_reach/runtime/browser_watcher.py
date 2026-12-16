"""Owner and idle watcher of the Agent Reach browser (`python -m agent_reach.runtime.browser_watcher`).

Started detached by runtime.browser. Holds ~/.agent-reach/browser/watcher.lock
so only one runs.

With --launch --cloak it owns a Cloak persistent context on every OS; otherwise
it uses the legacy Chrome pipe on POSIX or watches a Windows Chrome fallback.
The same 600-second idle timer handles all engines. Website extraction is done
by upstream tools. Snapshot writes are serialized with logout/removal.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import os
import ipaddress
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Optional
from urllib.parse import unquote, urlsplit

from . import bridge, browser


def _launch_with_pipe(chrome: str, url: str, *, headless: bool = True):
    """Start Chrome with the CDP pipe on its fds 3 (commands in) and 4 (replies out)."""
    if sys.platform == "win32":  # pragma: no cover
        raise NotImplementedError("pipe launch is not supported on Windows")
    import fcntl

    from .cdp import PipeConnection

    to_chrome_r, to_chrome_w = os.pipe()
    from_chrome_r, from_chrome_w = os.pipe()
    # Child ends above 4 so placing them on 3/4 never overwrites one with the other.
    child_in = fcntl.fcntl(to_chrome_r, fcntl.F_DUPFD_CLOEXEC, 10)
    child_out = fcntl.fcntl(from_chrome_w, fcntl.F_DUPFD_CLOEXEC, 10)
    for fd in (to_chrome_r, from_chrome_w):
        os.close(fd)

    def place_pipe() -> None:  # in the child, after fork: dup2 leaves 3/4 inheritable
        os.dup2(child_in, 3)
        os.dup2(child_out, 4)

    try:
        proc = subprocess.Popen(
            browser.chrome_argv(chrome, url, pipe=True, headless=headless),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            close_fds=False,  # Python fds are non-inheritable by default; only 3/4 get through
            preexec_fn=place_pipe,  # noqa: PLW1509 - single-threaded here
            start_new_session=True, env=_browser_env(),
        )
    finally:
        os.close(child_in)
        os.close(child_out)
    return proc, PipeConnection(to_chrome_w, from_chrome_r)


def _load_extension(conn) -> None:
    ext = browser.extension_dir()
    if not (ext / "manifest.json").is_file():
        print("OpenCLI extension missing; browser opened without it", file=sys.stderr, flush=True)
        return
    reply = conn.call("Extensions.loadUnpacked", {"path": str(ext)}, timeout=60)
    if "result" in reply:
        browser.update_state(extension_id=reply["result"].get("id"))
        print(f"extension loaded: {reply['result'].get('id')}", file=sys.stderr, flush=True)
    else:
        print(f"Extensions.loadUnpacked failed: {reply.get('error')}", file=sys.stderr, flush=True)


#: Relay limits: a local auth gateway for one browser, not a general proxy.
_RELAY_MAX_CONNECTIONS = 32
_RELAY_HANDSHAKE_TIMEOUT = 15.0
_RELAY_CONNECT_TIMEOUT = 15.0
_RELAY_IDLE_TIMEOUT = 120.0
_RELAY_ALLOWED_PORTS = frozenset({80, 443, 8080, 8443})
_RELAY_MAX_HEAD = 65536


class ProxyRelayError(RuntimeError):
    """Refused proxy configuration; message never contains credentials."""


def _browser_env() -> dict:
    """Browser process environment; dedicated HOME when a proxy CA is authorized.

    Chromium reads its NSS trust database from $HOME/.pki/nssdb. The parent
    only sets REACH_BROWSER_CA_SHA256 after explicit user opt-in, and the
    matching certificate was imported into the dedicated browser HOME, so
    trust never leaks into the user's general NSS database.
    """
    env = dict(os.environ)
    if env.get("REACH_BROWSER_CA_SHA256"):
        env["HOME"] = str(browser.browser_home_dir())
    return env


def _consume_proxy_handoff() -> Optional[str]:
    """Read the one-shot 0600 proxy handoff file and delete it immediately.

    Falls back to the legacy REACH_BROWSER_PROXY variable (popped so child
    processes do not inherit it) for direct/test invocation.
    """
    path = os.environ.pop("REACH_BROWSER_PROXY_FILE", "")
    if path:
        try:
            with open(path, encoding="utf-8") as handle:
                return handle.read().strip() or None
        except OSError:
            return None
        finally:
            with contextlib.suppress(OSError):
                os.unlink(path)
    return os.environ.pop("REACH_BROWSER_PROXY", None)


def _resolve_upstream(host: str, port: int) -> list:
    """Resolve the upstream proxy once; connecting to the checked address
    avoids a second, unchecked DNS answer (rebinding) at connect time."""
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        pass
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    addresses = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise ProxyRelayError("upstream proxy host did not resolve")
    return addresses


def _upstream_tls_context() -> ssl.SSLContext:
    """Verified TLS for an https upstream proxy; CA from SSL_CERT_FILE if set."""
    context = ssl.create_default_context()
    bundle = os.environ.get("SSL_CERT_FILE", "")
    if bundle:
        with contextlib.suppress(OSError, ssl.SSLError):
            context.load_verify_locations(cafile=bundle)
    return context


def _connect_upstream(scheme: str, host: str, port: int):
    addresses = _resolve_upstream(host, port)
    if scheme == "http" and any(ipaddress.ip_address(a).is_global for a in addresses):
        # Basic credentials must not cross a public network in cleartext.
        # Loopback/private/link-local egress proxies (the local-host case)
        # stay usable; anything else needs an https proxy.
        raise ProxyRelayError(
            "refusing to send proxy credentials over cleartext http to a "
            "public upstream; use an https proxy")
    last_error = None
    for address in addresses:
        try:
            raw = socket.create_connection((address, port), timeout=_RELAY_CONNECT_TIMEOUT)
        except OSError as exc:
            last_error = exc
            continue
        if scheme == "https":
            try:
                return _upstream_tls_context().wrap_socket(raw, server_hostname=host)
            except (OSError, ssl.SSLError) as exc:
                raw.close()
                raise ProxyRelayError(
                    "TLS to the https upstream proxy could not be verified") from exc
        return raw
    raise ProxyRelayError("upstream proxy is unreachable") from last_error


def _valid_connect_target(target: bytes) -> bool:
    try:
        host, _, port_text = target.decode("ascii").rpartition(":")
        port = int(port_text)
    except (UnicodeDecodeError, ValueError):
        return False
    return bool(host) and port in _RELAY_ALLOWED_PORTS


def _reject(client, status: bytes) -> None:
    with contextlib.suppress(OSError):
        client.sendall(b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\n\r\n")


def _relay_connection(client, scheme, upstream_host, upstream_port, auth_header):
    """Forward one browser CONNECT to the upstream proxy with auth.

    Chromium's inline proxy-auth and Playwright's CDP auth interceptor both
    fail against some authenticated egress proxies
    (ERR_TUNNEL_CONNECTION_FAILED while curl/socket CONNECT succeed). The
    browser therefore talks to a loopback relay with no credentials; only
    this hop adds Proxy-Authorization. The relay accepts CONNECT to a
    small port allowlist only, with handshake/connect/idle timeouts.
    Residual risk, stated plainly: any same-account local process that
    finds the random loopback port while the browser session lives can
    use the relay; it cannot read the credentials from it.
    """
    upstream = None
    try:
        client.settimeout(_RELAY_HANDSHAKE_TIMEOUT)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < _RELAY_MAX_HEAD:
            chunk = client.recv(4096)
            if not chunk:
                return
            data += chunk
        if b"\r\n\r\n" not in data:
            _reject(client, b"431 Request Header Fields Too Large")
            return
        head, rest = data.split(b"\r\n\r\n", 1)
        lines = head.split(b"\r\n")
        parts = lines[0].split(b" ")
        if len(parts) != 3 or parts[0] != b"CONNECT" or not parts[2].startswith(b"HTTP/"):
            _reject(client, b"405 Method Not Allowed")
            return
        if not _valid_connect_target(parts[1]):
            _reject(client, b"403 Forbidden")
            return
        lines = [line for line in lines
                 if not line.lower().startswith(b"proxy-authorization:")]
        lines.append(auth_header)
        try:
            upstream = _connect_upstream(scheme, upstream_host, upstream_port)
        except ProxyRelayError:
            _reject(client, b"502 Bad Gateway")
            return
        upstream.settimeout(_RELAY_HANDSHAKE_TIMEOUT)
        upstream.sendall(b"\r\n".join(lines) + b"\r\n\r\n" + rest)
        client.settimeout(None)
        upstream.settimeout(None)
        sockets = [client, upstream]
        while True:
            ready, _, _ = select.select(sockets, [], [], _RELAY_IDLE_TIMEOUT)
            if not ready:
                return
            for sock in ready:
                chunk = sock.recv(65536)
                if not chunk:
                    return
                (upstream if sock is client else client).sendall(chunk)
    except OSError:
        return
    finally:
        for sock in (client, upstream):
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()


def _start_proxy_relay(proxy):
    """Start the loopback relay for an authenticated proxy; return its port.

    Only http/https proxies are relayed. An authenticated proxy of any
    other scheme is refused explicitly instead of silently dropping its
    credentials. The relay lives and dies with the watcher (browser
    session) on a random loopback port, capped at
    _RELAY_MAX_CONNECTIONS concurrent connections.
    """
    parsed = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    if not parsed.hostname or not parsed.port or not parsed.username:
        return None
    if parsed.scheme not in ("http", "https"):
        raise ProxyRelayError(
            f"authenticated {parsed.scheme} proxies are not relayed; "
            "use an http or https proxy")
    if parsed.scheme == "http":
        # Fail at startup, not per connection, for public cleartext auth.
        addresses = _resolve_upstream(parsed.hostname, parsed.port)
        if any(ipaddress.ip_address(a).is_global for a in addresses):
            raise ProxyRelayError(
                "refusing to send proxy credentials over cleartext http to a "
                "public upstream; use an https proxy")
    credentials = unquote(parsed.username) + ":" + unquote(parsed.password or "")
    auth_header = b"Proxy-Authorization: Basic " + base64.b64encode(credentials.encode())
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    server.listen(_RELAY_MAX_CONNECTIONS)
    port = server.getsockname()[1]
    slots = threading.BoundedSemaphore(_RELAY_MAX_CONNECTIONS)

    def serve(client):
        try:
            _relay_connection(client, parsed.scheme, parsed.hostname,
                              parsed.port, auth_header)
        finally:
            slots.release()

    def accept_loop():
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            if not slots.acquire(blocking=False):
                _reject(client, b"503 Service Unavailable")
                with contextlib.suppress(OSError):
                    client.close()
                continue
            threading.Thread(target=serve, args=(client,), daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()
    return port


def _cloak_proxy_options(proxy):
    if not proxy:
        return None
    relay_port = _start_proxy_relay(proxy)
    if relay_port is not None:
        return {"server": "http://127.0.0.1:" + str(relay_port),
                "bypass": "localhost,127.0.0.1,[::1]"}
    parsed = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    host = "[" + parsed.hostname + "]" if parsed.hostname and ":" in parsed.hostname else parsed.hostname
    return {"server": parsed.scheme + "://" + str(host) + ":" + str(parsed.port),
            "bypass": "localhost,127.0.0.1,[::1]"}


def _launch_cloak(url: str, *, headless: bool = True, proxy: Optional[str] = None):
    """Use the SDK's public launcher; one persistent profile, no site rules."""
    from cloakbrowser import launch_persistent_context

    if proxy is None:
        proxy = _consume_proxy_handoff()
    proxy_options = _cloak_proxy_options(proxy)

    ctx = launch_persistent_context(
        str(browser.profile_dir()), headless=headless, locale="zh-CN",
        args=["--remote-debugging-address=127.0.0.1", f"--remote-debugging-port={browser.CDP_PORT}"],
        extension_paths=[str(browser.extension_dir())],
        proxy=proxy_options, env=_browser_env(),
    )
    if not ctx.pages:
        ctx.new_page()
    return ctx


def watch(idle: Optional[float] = None, poll: float = 2.0, *, launch: Optional[str] = None,
          chrome: Optional[str] = None, cloak: bool = False, headless: bool = True) -> str:
    """Run until the browser is gone. Returns why it stopped."""
    idle = browser.IDLE_LIMIT if idle is None else idle
    proxy = _consume_proxy_handoff() if launch is not None else None
    fd = browser._open_lock(browser.watcher_lock_path())
    proc = conn = ctx = bridge_proc = None
    try:
        # A probe (watcher_running) holds the lock for an instant; a live watcher holds it for good.
        # A watcher of a browser that just closed may still be on its way out: give it a moment.
        if not browser.wait_for(lambda: browser.try_lock(fd), 10.0 if launch else 2.0, interval=0.1):
            return "another watcher is running"
        bridge_proc = bridge.start()
        if launch is not None:
            if browser.is_running():
                return "a browser is already using the debugging port"
            if cloak:
                ctx = _launch_cloak(launch, headless=headless, proxy=proxy)
            else:
                proc, conn = _launch_with_pipe(chrome or browser.ensure_chrome(), "about:blank", headless=headless)
                _load_extension(conn)
            browser.update_state(running_backend="cloakbrowser" if cloak else "chrome",
                                 profile_backend="cloakbrowser" if cloak else "chrome", headless=headless)
            browser.restore_session()
            if launch != "about:blank":
                if ctx is not None:
                    ctx.pages[0].goto(launch, wait_until="domcontentloaded", timeout=30000)
                else:
                    browser.open_url(launch)
        browser.update_state(bridge_pid=bridge_proc.pid if bridge_proc else None, bridge_note=None)
        began = time.time()

        def gone() -> bool:
            if conn is not None:
                return conn.closed.is_set() or (proc is not None and proc.poll() is not None)
            return not browser.is_running()

        while True:
            if gone():
                return "browser closed"
            if bridge_proc is not None and bridge_proc.poll() is not None:
                return "owned Bridge exited; browser closed with it"
            browser.observe_activity()
            browser.save_session()
            used = max(began, browser.last_used() or 0.0)
            left = used + idle - time.time()
            if left <= 0:
                with contextlib.suppress(Exception), browser.start_lock(wait=5.0):
                    used = max(began, browser.last_used() or 0.0)
                    if used + idle <= time.time() and browser.stop():
                        return "closed after idle"
                left = poll  # used again meanwhile, or close failed: check later
            pause = min(poll, left + 0.5)
            if ctx is not None:
                try:
                    ctx.wait_for_event("close", timeout=max(1, int(pause * 1000)))
                except Exception as exc:
                    if type(exc).__name__ != "TimeoutError":
                        if not browser.is_running():
                            return "browser closed"
                        raise
            elif conn is not None:
                conn.closed.wait(pause)  # wake the moment Chrome exits
            else:
                time.sleep(pause)
    finally:
        if ctx is not None:
            with contextlib.suppress(Exception):
                ctx.close()
        if conn is not None:
            conn.close()  # Chrome exits when its pipe closes
        if proc is not None:
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(5)
        bridge.close(bridge_proc)
        browser.update_state(bridge_note=None, bridge_pid=None)
        os.close(fd)


def main() -> None:
    parser = argparse.ArgumentParser(prog="agent_reach.runtime.browser_watcher")
    parser.add_argument("--idle", type=float, default=None, help="seconds without use before closing")
    parser.add_argument("--launch", default=None, help="start Chrome with this URL and own it (macOS/Linux)")
    parser.add_argument("--chrome", default=None, help="Chrome binary for --launch")
    parser.add_argument("--cloak", action="store_true", help="use CloakBrowser's public launcher")
    parser.add_argument("--headed", action="store_true", help="show a window for human login")
    ns = parser.parse_args()
    reason = watch(ns.idle, launch=ns.launch, chrome=ns.chrome, cloak=ns.cloak, headless=not ns.headed)
    print(reason, file=sys.stderr, flush=True)
    sys.exit(0 if reason in ("browser closed", "closed after idle") else 1)


if __name__ == "__main__":
    main()
