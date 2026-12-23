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
import ipaddress
import os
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


def _launch_with_pipe(chrome: str, url: str, *, headless: bool = True, proxy: Optional[str] = None):
    """Start Chrome with the CDP pipe on its fds 3 (commands in) and 4 (replies out).

    An authenticated proxy goes through the same loopback relay as the
    Cloak path: --proxy-server cannot carry credentials, so handing Chrome
    the bare upstream endpoint would silently drop its auth. A refused
    proxy configuration raises ProxyRelayError before Chrome starts.
    """
    proxy_server = _proxy_server_for(proxy)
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
            browser.chrome_argv(chrome, url, pipe=True, headless=headless, proxy_server=proxy_server),
            # stderr inherited so Chrome's exit reason lands in watcher.log.
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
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

    A configured-but-unreadable or empty handoff raises ProxyRelayError:
    when a proxy was configured, failing to receive it is a startup
    failure, never a reason to launch the browser directly. Only a truly
    absent handoff (no proxy configured) returns None. The legacy
    REACH_BROWSER_PROXY variable (popped so child processes do not inherit
    it) is held to the same rule for direct/test invocation.

    Deletion failure is not ignored either: the file holds proxy
    credentials, so a failed unlink warns without the credential value
    and refuses the launch; the parent retries the deletion on its
    failure path and `_cleanup_stale_handoffs` recycles any leftover at
    the next launch (blocking it explicitly if still undeletable).
    """
    path = os.environ.pop("REACH_BROWSER_PROXY_FILE", None)
    if path is not None:
        delete_error = None
        try:
            with open(path, encoding="utf-8") as handle:
                value = handle.read().strip()
        except OSError as exc:
            raise ProxyRelayError(
                "configured proxy handoff could not be read; refusing to "
                "launch the browser without the configured proxy") from exc
        finally:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                delete_error = exc
                print(f"warning: could not delete proxy credential handoff "
                      f"file {path} ({exc.strerror or exc}); it contains "
                      f"proxy credentials — delete it manually",
                      file=sys.stderr, flush=True)
        if delete_error is not None:
            raise ProxyRelayError(
                "proxy credential handoff file could not be deleted after "
                "reading; refusing to launch with credentials left on disk")
        if not value:
            raise ProxyRelayError(
                "configured proxy handoff was empty; refusing to launch "
                "the browser without the configured proxy")
        return value
    legacy = os.environ.pop("REACH_BROWSER_PROXY", None)
    if legacy is not None and not legacy.strip():
        raise ProxyRelayError(
            "configured proxy was empty; refusing to launch the browser "
            "without the configured proxy")
    return legacy.strip() if legacy else None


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


def _plaintext_local_endpoints() -> tuple:
    """Exact endpoints approved for cleartext proxy credentials, if any.

    The parent hands the effective list over as
    REACH_BROWSER_PROXY_PLAINTEXT_LOCAL (the watcher may run under a Python
    without yaml); direct invocation may set
    AGENT_REACH_PROXY_ALLOW_PLAINTEXT_LOCAL or the saved config instead.
    Malformed approval is a configuration error, not an empty approval.
    """
    for name in ("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL",
                 "AGENT_REACH_PROXY_ALLOW_PLAINTEXT_LOCAL"):
        raw = os.environ.get(name, "").strip()
        if raw:
            try:
                return browser.normalize_plaintext_local_endpoints(raw)
            except ValueError as exc:
                raise ProxyRelayError(str(exc)) from None
    try:
        return browser.proxy_plaintext_local_endpoints()
    except Exception as exc:  # noqa: BLE001
        if exc.__class__.__name__ in ("ReachError", "ValueError"):
            raise ProxyRelayError(str(exc)) from None
        return ()  # no yaml under the Cloak Python: no readable config


def _plaintext_local_approved(host: str, port: int, addresses: list) -> bool:
    """True only for an explicitly approved exact local endpoint.

    Both conditions are required: the exact host:port was opted in via
    `configure proxy-allow-plaintext-local` (or its env equivalent), and
    every resolved address is non-global (loopback/private/link-local).
    "Non-global" alone never approves cleartext credentials, and listing a
    public endpoint does not approve it either.
    """
    if (host.lower(), port) not in _plaintext_local_endpoints():
        return False
    return all(not ipaddress.ip_address(a).is_global for a in addresses)


def _refuse_cleartext() -> ProxyRelayError:
    return ProxyRelayError(
        "refusing to send proxy credentials over cleartext http; use an "
        "https proxy, or explicitly approve this exact local endpoint with "
        "`agent-reach configure proxy-allow-plaintext-local <host:port>`")


def _upstream_tls_context() -> ssl.SSLContext:
    """Verified TLS for an https upstream proxy; CA from SSL_CERT_FILE if set.

    Verification is against the system roots plus SSL_CERT_FILE. This is
    deliberately separate from the browser CA fingerprint opt-in, which
    selects one CA for the browser's NSS database and does not pin the
    upstream proxy's certificate. A configured bundle that cannot be loaded
    is an explicit error, not a silent fallback to other roots.
    """
    context = ssl.create_default_context()
    bundle = os.environ.get("SSL_CERT_FILE", "")
    if bundle:
        try:
            context.load_verify_locations(cafile=bundle)
        except (OSError, ssl.SSLError) as exc:
            raise ProxyRelayError(
                "SSL_CERT_FILE could not be loaded for upstream proxy TLS "
                "verification") from exc
    return context


def _connect_upstream(scheme: str, host: str, port: int):
    addresses = _resolve_upstream(host, port)
    if scheme == "http" and not _plaintext_local_approved(host, port, addresses):
        # Basic credentials travel in cleartext on this hop. Default is
        # verified TLS (https proxy); cleartext needs the exact local
        # endpoint explicitly approved, re-checked on every connection so
        # a DNS change to a public address revokes it in practice.
        raise _refuse_cleartext()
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
    Residual risk, stated plainly: the relay has no caller authentication.
    A per-session token cannot be carried by Chrome's --proxy-server flag,
    and the Playwright proxy-auth interceptor is the mechanism that already
    failed against authenticated egress proxies (the reason this relay
    exists), so token auth is not viable for the browser paths supported
    here. Any process in the same network namespace that finds the random
    loopback port while the browser session lives can use the relay as a
    CONNECT proxy; it cannot read the credentials from it. Shared hosts
    with untrusted local processes are outside the supported boundary.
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
        # Fail at startup, not per connection, for unapproved cleartext auth.
        addresses = _resolve_upstream(parsed.hostname, parsed.port)
        if not _plaintext_local_approved(parsed.hostname, parsed.port, addresses):
            raise _refuse_cleartext()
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


def _proxy_server_for(proxy) -> str:
    """Browser-facing proxy endpoint for `proxy` ("" when none configured).

    Authenticated proxies are fronted by the loopback relay; unauthenticated
    ones are passed through as scheme/host/port (no credentials exist to
    protect). Refused configurations raise ProxyRelayError.
    """
    if not proxy:
        return ""
    relay_port = _start_proxy_relay(proxy)
    if relay_port is not None:
        return "http://127.0.0.1:" + str(relay_port)
    parsed = urlsplit(proxy if "://" in proxy else "http://" + proxy)
    if not parsed.hostname or not parsed.port:
        raise ProxyRelayError("configured proxy has no usable host:port")
    host = "[" + parsed.hostname + "]" if ":" in parsed.hostname else parsed.hostname
    return parsed.scheme + "://" + str(host) + ":" + str(parsed.port)


def _cloak_proxy_options(proxy):
    if not proxy:
        return None
    return {"server": _proxy_server_for(proxy),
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
    if launch is not None and proxy is None:
        # Direct invocation without a handoff: a proxy saved in config must
        # still be honoured (or refused), never silently bypassed. The
        # parent normally hands the effective proxy over explicitly.
        proxy = browser.browser_proxy() or None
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
                proc, conn = _launch_with_pipe(chrome or browser.ensure_chrome(), "about:blank",
                                               headless=headless, proxy=proxy)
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
    try:
        reason = watch(ns.idle, launch=ns.launch, chrome=ns.chrome, cloak=ns.cloak, headless=not ns.headed)
    except ProxyRelayError as exc:
        # Configured proxy refused/undelivered: startup failure, no direct
        # fallback was attempted.
        print(f"browser launch refused: {exc}", file=sys.stderr, flush=True)
        sys.exit(1)
    print(reason, file=sys.stderr, flush=True)
    sys.exit(0 if reason in ("browser closed", "closed after idle") else 1)


if __name__ == "__main__":
    main()
