"""The Agent Reach dedicated browser.

One Reach-owned profile under ~/.agent-reach/browser/profile is shared by all
browser channels. CloakBrowser is preferred; installation/download failure falls
back to installed Chrome. The existing watcher owns the browser, loads OpenCLI,
and closes it after 600 seconds without use. Website adapters stay upstream.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Iterator, List, Optional

from agent_reach.utils.paths import (
    PrivatePathError,
    atomic_write_private_text,
    home_dir,
    make_private_dir,
    read_small_text_no_follow,
    tighten_private_tree,
)
from agent_reach.utils.process import windows_hidden_kwargs

DEFAULT_CDP_PORT = 9222


def configured_port() -> int:
    """Port from `agent-reach configure browser-port`, else 9222 (another tool may own 9222).

    The watcher runs under the CloakBrowser Python (no yaml), so `_launch` hands it the port in the environment.
    """
    with contextlib.suppress(Exception):
        raw = os.environ.get("REACH_BROWSER_PORT")
        if raw is None:
            from agent_reach.config import Config

            raw = Config(read_only=True).get("browser_port")
        port = int(raw or 0)
        if 1024 <= port <= 65535:
            return port
    return DEFAULT_CDP_PORT


CDP_PORT = configured_port()

_PROXY_ENV_VARS = (
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "http_proxy",
    "HTTP_PROXY",
)


def browser_proxy() -> str:
    """Proxy for the dedicated browser: `configure proxy` first, else environment.

    Upstream only honoured the saved config value, so on hosts where egress
    must go through the environment proxy (HTTPS_PROXY / ALL_PROXY /
    HTTP_PROXY) the dedicated browser connected directly and every site
    fetch failed. Only the environment is read as a fallback; no proxy
    address or credential is stored in code or logs. With neither set this
    returns "" and behaviour matches upstream.
    """
    with contextlib.suppress(Exception):
        from agent_reach.config import Config

        saved = Config(read_only=True).get("proxy")
        if saved:
            return str(saved)
    for name in _PROXY_ENV_VARS:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""
CDP_URL = f"http://127.0.0.1:{CDP_PORT}"
_CONTEXT_RE = re.compile(r"^\s*(\S+)\s+[—-]\s+connected\b", re.M)

#: Close the browser after this many seconds without Agent Reach use.
IDLE_LIMIT = 600.0
#: Longest wait for a cold start (measured ~42 s to OpenCLI connect on a Mac).
START_WAIT = 90.0
#: Extra wait for a browser that has been up longer than START_WAIT.
_RUNNING_GRACE = 5.0
_LOCK_WAIT = START_WAIT + 30.0
#: How long Windows setup waits for the user to add the extension from the Web Store.
_STORE_WAIT = 180.0

# The OpenCLI extension is pinned: exact release tag, asset name and SHA-256.
# Hash source: GitHub release asset `digest` for v2.1.0, read 2026-12-16.
# Bump all three together in a reviewed release; never float to "latest".
OPENCLI_RELEASE_TAG = "v2.1.0"
OPENCLI_EXTENSION_ASSET = "opencli-extension-v1.0.28.zip"
OPENCLI_EXTENSION_VERSION = "1.0.28"
OPENCLI_EXTENSION_SHA256 = "804aca7a1ea7e80f301ee985b7029c24a1a0a741d1953ccf263db88bc15c2902"
OPENCLI_RELEASE_API = f"https://api.github.com/repos/jackwener/OpenCLI/releases/tags/{OPENCLI_RELEASE_TAG}"
_USER_AGENT = "agent-reach"



def _pem_certificates(bundle: str) -> list:
    """Split a PEM bundle into individual certificate blocks."""
    blocks, current = [], []
    for line in bundle.splitlines():
        if "BEGIN CERTIFICATE" in line:
            current = [line]
        elif current:
            current.append(line)
            if "END CERTIFICATE" in line:
                blocks.append("\n".join(current) + "\n")
                current = []
    return blocks


def normalize_ca_fingerprint(value) -> Optional[str]:
    """Normalize a SHA-256 certificate fingerprint; None for empty/"none".

    Raises ValueError for anything that is not 64 hex digits (colons and
    spaces are allowed as separators, as certutil prints them).
    """
    if value is None:
        return None
    text = re.sub(r"[:\s]", "", str(value)).strip().lower()
    if text in ("", "none", "off", "false"):
        return None
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise ValueError("proxy CA fingerprint must be a SHA-256 fingerprint (64 hex digits)")
    return text


def proxy_ca_authorization() -> tuple:
    """(fingerprint, source) for the proxy-CA opt-in; source is env/config/None.

    Opt-in only, batch-1 style: `AGENT_REACH_PROXY_CA_SHA256` env var or
    `agent-reach configure proxy-ca-sha256 <fingerprint>`. The environment
    takes precedence over the saved config, explicitly: when the env var is
    set (including to "none", which disables the opt-in) the config value is
    ignored. Callers that report authorization state must name the source so
    clearing the config is never mistaken for revoking an env authorization.
    Without either, no CA is ever imported and behaviour matches upstream.

    This fingerprint authorizes importing one CA into the dedicated
    browser's NSS database (trust for sites reached through a TLS-terminating
    proxy). It is not a pin for the relay's TLS connection to an https
    upstream proxy; that hop is verified against the system roots plus
    SSL_CERT_FILE (see browser_watcher._upstream_tls_context).
    """
    raw = os.environ.get("AGENT_REACH_PROXY_CA_SHA256", "").strip()
    try:
        if raw:
            return normalize_ca_fingerprint(raw), "env"
        saved = ""
        with contextlib.suppress(Exception):
            from agent_reach.config import Config

            saved = str(Config(read_only=True).get("proxy_ca_sha256") or "").strip()
        if saved:
            return normalize_ca_fingerprint(saved), "config"
    except ValueError as exc:
        raise _ca_error(f"invalid proxy CA authorization: {exc}") from None
    return None, None


def proxy_ca_fingerprint() -> Optional[str]:
    """Explicitly authorized proxy-CA fingerprint, or None (default)."""
    return proxy_ca_authorization()[0]


def normalize_plaintext_local_endpoints(value) -> tuple:
    """Normalize an approved-plaintext-endpoint list to ((host, port), ...).

    Accepts a comma-separated string (or iterable) of exact ``host:port``
    endpoints, IPv6 hosts bracketed. Empty/"none" means no endpoint is
    approved. Raises ValueError for anything else (schemes, credentials,
    paths, missing ports): approval is for one exact local endpoint, never
    a pattern.
    """
    if value is None:
        return ()
    items = value.split(",") if isinstance(value, str) else list(value)
    endpoints = []
    for item in items:
        text = str(item).strip()
        if text.lower() in ("", "none", "off", "false"):
            continue
        parsed = urllib.parse.urlsplit("//" + text)
        try:
            host, port = parsed.hostname, parsed.port
        except ValueError:
            host = port = None
        if (not host or not port or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment
                or any(ch.isspace() for ch in text)):
            raise ValueError(
                "proxy-allow-plaintext-local endpoints must be exact host:port "
                "values (comma-separated), without scheme or credentials")
        endpoint = (host.lower(), port)
        if endpoint not in endpoints:
            endpoints.append(endpoint)
    return tuple(endpoints)


def proxy_plaintext_local_authorization() -> tuple:
    """(endpoints, source) approved for cleartext http proxy credentials.

    Default: none approved, so Basic credentials are only ever sent over
    verified TLS to an https proxy. A local cleartext egress proxy needs an
    explicit opt-in naming its exact host:port:
    `agent-reach configure proxy-allow-plaintext-local <host:port>` or
    `AGENT_REACH_PROXY_ALLOW_PLAINTEXT_LOCAL`. The environment takes
    precedence over the saved config, as with the CA fingerprint. Approval
    only takes effect when the endpoint also resolves to non-global
    (loopback/private/link-local) addresses; a public endpoint is refused
    even if listed.
    """
    raw = os.environ.get("AGENT_REACH_PROXY_ALLOW_PLAINTEXT_LOCAL", "").strip()
    saved = ""
    if not raw:
        with contextlib.suppress(Exception):
            from agent_reach.config import Config

            saved = str(Config(read_only=True).get("proxy_allow_plaintext_local") or "").strip()
    try:
        if raw:
            return normalize_plaintext_local_endpoints(raw), "env"
        if saved:
            return normalize_plaintext_local_endpoints(saved), "config"
    except ValueError as exc:
        from .result import NEED_SETUP, ReachError

        raise ReachError(NEED_SETUP, f"invalid plaintext-local approval: {exc}") from None
    return (), None


def proxy_plaintext_local_endpoints() -> tuple:
    """Exact host:port endpoints approved for cleartext proxy credentials."""
    return proxy_plaintext_local_authorization()[0]


def format_plaintext_local_endpoints(endpoints) -> str:
    """Render approved endpoints back to the comma-separated config form."""
    return ",".join(
        f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        for host, port in endpoints)


def legacy_proxy_ca_db() -> Optional[Path]:
    """Ordinary-HOME NSS db an older fork version may have imported CAs into.

    The current code only trusts the dedicated browser HOME and never
    touches ~/.pki/nssdb, so it cannot claim to auto-clear a legacy import:
    callers surface this as a manual-migration hint instead.
    """
    legacy = home_dir() / ".pki" / "nssdb"
    return legacy if (legacy / "cert9.db").exists() else None


def browser_home_dir() -> Path:
    """Dedicated HOME for the browser process when a proxy CA is authorized.

    Chromium reads its NSS trust database from $HOME/.pki/nssdb, so giving
    the dedicated browser its own HOME keeps the imported CA out of the
    user's general NSS database and other same-account programs. Deleting
    this directory removes the trust again.
    """
    return browser_root() / "home"


def _proxy_ca_nssdb() -> Path:
    return browser_home_dir() / ".pki" / "nssdb"


def _ca_error(message: str):
    from .result import NEED_SETUP, ReachError

    return ReachError(
        NEED_SETUP, message,
        hint="Check `agent-reach configure proxy-ca-sha256 <SHA-256 fingerprint>` "
             "and SSL_CERT_FILE, or clear the opt-in with "
             "`agent-reach configure proxy-ca-sha256 none`. Certificate errors "
             "are never ignored instead.")


def _managed_ca_nicknames(certutil: str, nssdb: Path) -> list:
    """Nicknames of Reach-managed proxy CAs currently in the dedicated db.

    Raises _ca_error when the database cannot be listed: an unverifiable
    trust state is never reported as clean.
    """
    listed = subprocess.run([certutil, "-d", f"sql:{nssdb}", "-L"],
                            capture_output=True, timeout=15, text=True)
    if listed.returncode != 0:
        raise _ca_error("could not list the dedicated browser NSS database")
    return re.findall(r"^(reach-proxy-ca-[0-9a-f]+)\s", listed.stdout or "", re.M)


def _managed_ca_fingerprint(certutil: str, nssdb: Path, nickname: str):
    shown = subprocess.run([certutil, "-d", f"sql:{nssdb}", "-L", "-n", nickname],
                           capture_output=True, timeout=15, text=True)
    if shown.returncode != 0:
        return None
    found = re.search(r"Fingerprint \(SHA-256\):\s*([0-9A-Fa-f:]+)", shown.stdout or "")
    return normalize_ca_fingerprint(found[1]) if found else None


def _delete_managed_ca(certutil: str, nssdb: Path, nickname: str) -> None:
    result = subprocess.run([certutil, "-d", f"sql:{nssdb}", "-D", "-n", nickname],
                            capture_output=True, timeout=15, text=True)
    if result.returncode != 0:
        raise _ca_error(
            "could not remove a previously authorized proxy CA from the "
            "dedicated browser NSS database; trust cleanup is incomplete")


def ensure_proxy_ca_trusted() -> bool:
    """Import the one explicitly authorized proxy CA into the browser NSS db.

    Default off: without a configured SHA-256 fingerprint nothing is
    imported. With one, exactly the certificate in SSL_CERT_FILE whose
    DER fingerprint matches is imported into the dedicated browser HOME's
    NSS database (never the user's ~/.pki/nssdb), the import is verified
    by reading the fingerprint back, and any failure raises instead of
    silently continuing or ignoring certificate errors.

    Rotation is closed-loop: after the current CA is verified, every other
    Reach-managed CA left from a previous authorization is deleted, and the
    database is listed again to prove only the currently authorized managed
    CA remains. If an old CA cannot be removed, this raises rather than
    launching with stale trust. With no fingerprint authorized, any managed
    CA left from a revoked authorization is removed and verified absent
    before launch, so revocation is not left sitting in the database.
    Returns True when a CA was imported/verified, False when none is
    authorized (after that cleanup).
    """
    fingerprint = proxy_ca_fingerprint()
    if fingerprint is None:
        remove_proxy_ca_trusted()
        return False
    bundle_path = os.environ.get("SSL_CERT_FILE", "")
    certutil = shutil.which("certutil")
    if not bundle_path:
        raise _ca_error("proxy CA trust is authorized but SSL_CERT_FILE is not set")
    if not certutil:
        raise _ca_error("proxy CA trust is authorized but certutil is not available")
    try:
        bundle = Path(bundle_path).read_text("utf-8", "replace")
    except OSError as exc:
        raise _ca_error(f"proxy CA bundle could not be read: {exc.strerror or exc}") from None
    match = None
    for certificate in _pem_certificates(bundle):
        try:
            der = ssl.PEM_cert_to_DER_cert(certificate)
        except ValueError:
            continue
        if hashlib.sha256(der).hexdigest() == fingerprint:
            match = certificate
            break
    if match is None:
        raise _ca_error("no certificate in SSL_CERT_FILE matches the authorized "
                        "proxy CA fingerprint; nothing was imported")
    nssdb = _proxy_ca_nssdb()
    nickname = "reach-proxy-ca-" + fingerprint[:16]
    try:
        make_private_dir(nssdb)
        if not (nssdb / "cert9.db").exists():
            created = subprocess.run([certutil, "-d", f"sql:{nssdb}", "-N", "--empty-password"],
                                     capture_output=True, timeout=15, text=True)
            if created.returncode != 0:
                raise _ca_error("could not create the dedicated browser NSS database")
        existing = _managed_ca_nicknames(certutil, nssdb)
        if nickname in existing and _managed_ca_fingerprint(certutil, nssdb, nickname) != fingerprint:
            # Same nickname, different certificate (stale or colliding):
            # remove it so the authorized certificate is what gets imported.
            _delete_managed_ca(certutil, nssdb, nickname)
            existing.remove(nickname)
        if nickname not in existing:
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as handle:
                handle.write(match)
                temp_path = handle.name
            try:
                imported = subprocess.run(
                    [certutil, "-d", f"sql:{nssdb}", "-A", "-t", "C,,",
                     "-n", nickname, "-i", temp_path],
                    capture_output=True, timeout=15, text=True)
            finally:
                with contextlib.suppress(OSError):
                    os.unlink(temp_path)
            if imported.returncode != 0:
                raise _ca_error("certutil refused to import the authorized proxy CA")
        if _managed_ca_fingerprint(certutil, nssdb, nickname) != fingerprint:
            raise _ca_error("imported proxy CA fingerprint could not be verified; "
                            "remove the dedicated browser home and retry")
        # Rotation cleanup: only the currently authorized managed CA may
        # remain trusted. Unmanaged certificates are not ours to delete.
        for stale in _managed_ca_nicknames(certutil, nssdb):
            if stale != nickname:
                _delete_managed_ca(certutil, nssdb, stale)
        remaining = _managed_ca_nicknames(certutil, nssdb)
        if remaining != [nickname]:
            raise _ca_error(
                "dedicated browser NSS database does not contain exactly the "
                "authorized proxy CA after rotation cleanup; refusing to launch")
    except subprocess.TimeoutExpired:
        raise _ca_error("certutil timed out while importing the authorized proxy CA") from None
    return True


def remove_proxy_ca_trusted() -> bool:
    """Remove every Reach-managed proxy CA from the dedicated NSS db.

    Returns True when at least one certificate was removed, False when the
    database provably holds no managed CA (including no database at all).
    Raises _ca_error when removal or the post-removal verification fails:
    a failed cleanup is never reported as revoked.
    """
    nssdb = _proxy_ca_nssdb()
    if not (nssdb / "cert9.db").exists():
        return False
    certutil = shutil.which("certutil")
    if not certutil:
        raise _ca_error("a dedicated browser NSS database exists but certutil "
                        "is not available to remove/verify the proxy CA")
    try:
        nicknames = _managed_ca_nicknames(certutil, nssdb)
        for nickname in nicknames:
            _delete_managed_ca(certutil, nssdb, nickname)
        remaining = _managed_ca_nicknames(certutil, nssdb)
    except subprocess.TimeoutExpired:
        raise _ca_error("certutil timed out while removing the proxy CA") from None
    if remaining:
        raise _ca_error("proxy CA removal could not be verified; a managed CA "
                        "is still present in the dedicated browser NSS database")
    return bool(nicknames)


# ── live-session CA generation ──
#
# Removing a CA from the NSS database does not change what an already
# running browser trusts: Chromium loaded its trust store at startup and
# existing connections keep the old verification. Revocation/rotation is
# therefore only in effect once the pre-change session is terminated, and
# a session launched before the change must never be reused afterwards.
# Each launch records the authorized fingerprint and the CA config
# generation it started under; `configure proxy-ca-sha256` bumps the
# generation when the effective authorization changes and terminates the
# running session before reporting the change as in effect. The bump
# also records the fingerprint it belongs to, so a change whose config
# committed but whose bump failed is detectable as pending and a retry
# of the same fingerprint converges it instead of shortcutting.

def ca_config_generation(state: Optional[dict] = None) -> int:
    """Monotonic counter bumped whenever the effective CA authorization changes."""
    value = (_load_state() if state is None else state).get("ca_config_generation")
    return value if isinstance(value, int) and value >= 0 else 0


# Sentinel distinguishing "caller did not name a fingerprint" from an
# explicit revocation (fingerprint=None) in bump_ca_config_generation.
_GENERATION_FINGERPRINT_UNSET = object()


def bump_ca_config_generation(fingerprint=_GENERATION_FINGERPRINT_UNSET) -> int:
    """Advance the CA config generation, recording what it was bumped for.

    ``fingerprint`` is the effective authorization the new generation
    belongs to (None for a revocation, stored as ""). Recording it in
    the same state write as the counter lets a later configure tell
    whether the generation already covers the saved config or a bump is
    still pending after a committed-but-unbumped change (see
    ca_generation_pending). Callers that do not name a fingerprint leave
    the recorded one untouched.
    """
    generation = ca_config_generation() + 1
    changes: dict = {"ca_config_generation": generation}
    if fingerprint is not _GENERATION_FINGERPRINT_UNSET:
        changes["ca_generation_fingerprint"] = fingerprint or ""
    update_state(**changes)
    return generation


def ca_generation_pending(fingerprint, state: Optional[dict] = None) -> bool:
    """True when the generation does not yet cover ``fingerprint``.

    This is the state left behind when a configure committed the new
    config but advancing the generation then failed: the saved
    fingerprint differs from the one the current generation was bumped
    for. A missing record (state written by an older version) also
    counts as pending, so the first same-fingerprint configure after an
    upgrade converges the generation once instead of shortcutting past
    an unproven state.
    """
    state = _load_state() if state is None else state
    if "ca_generation_fingerprint" not in state:
        return True
    return (state.get("ca_generation_fingerprint") or None) != (fingerprint or None)


def session_ca_stale() -> bool:
    """True when a running session predates the current CA authorization.

    Compares the fingerprint/generation recorded at launch against the
    currently effective authorization. A session with no record (launched
    by an older version) is treated as stale: its trust state cannot be
    proven, so it is restarted once rather than reused.
    """
    state = _load_state()
    if "ca_session_fingerprint" not in state:
        return True
    if (state.get("ca_session_fingerprint") or None) != proxy_ca_fingerprint():
        return True
    return state.get("ca_session_generation") != ca_config_generation(state)


def terminate_running_session() -> bool:
    """Terminate the dedicated watcher/browser session, verified gone.

    Returns True when a session was running and is now stopped (browser
    closed and watcher exited), False when nothing was running. Raises
    ReachError when termination cannot be verified — including a watcher
    that stays alive without a browser, or a debugging port owned by an
    unmanaged browser — so callers never report a CA change as in effect
    while a pre-change session may still hold the old trust. Caller holds
    start_lock(), which also excludes a launch still in progress.
    """
    from .result import UPSTREAM_BROKEN, ReachError

    if is_running():
        _close_for_restart()  # stop() + wait for the watcher; raises if unverified
        if is_running() or watcher_running():
            raise ReachError(
                UPSTREAM_BROKEN,
                "the dedicated browser session could not be verified stopped; "
                "the proxy CA change is not in effect for the running session")
        return True
    if watcher_running():
        # Watcher without a browser (exiting, or a Windows idle watcher):
        # give it a moment to go, then refuse to claim a clean slate.
        if not wait_for(lambda: not watcher_running(), 5.0, interval=0.1):
            raise ReachError(
                UPSTREAM_BROKEN,
                "a dedicated browser watcher is still running without a "
                "browser; the proxy CA change cannot be verified in effect "
                "until it exits")
        return True
    return False


def browser_root() -> Path:
    return home_dir() / ".agent-reach" / "browser"


def profile_dir() -> Path:
    return browser_root() / "profile"


def extension_dir() -> Path:
    return browser_root() / "extension"


def watcher_log_path() -> Path:
    return browser_root() / "watcher.log"


def _startup_failure_detail() -> str:
    """Chrome's last FATAL line from the watcher log, else its last line: why the browser did not open."""
    with contextlib.suppress(OSError):
        lines = watcher_log_path().read_text("utf-8", "replace").strip().splitlines()
        fatal = [line for line in lines if ":FATAL:" in line]
        return (fatal or lines or [""])[-1][:300]
    return ""


def _state_path() -> Path:
    return browser_root() / "state.json"


def _last_used_path() -> Path:
    return browser_root() / "last_used"


def _start_lock_path() -> Path:
    return browser_root() / "start.lock"


def watcher_lock_path() -> Path:
    return browser_root() / "watcher.lock"


def _load_state() -> dict:
    try:
        text = read_small_text_no_follow(_state_path(), max_bytes=64 * 1024)
    except (OSError, PrivatePathError):
        return {}
    try:
        return json.loads(text) if text else {}
    except ValueError:
        return {}


def _save_state(state: dict) -> None:
    from . import state as ledger
    make_private_dir(browser_root())
    ledger.remember_path(_state_path(), "browser lifecycle state")
    atomic_write_private_text(_state_path(), json.dumps(state, indent=2))


def update_state(**changes) -> None:
    """Merge `changes` into the browser state (None deletes a key); re-reads first, other processes write too."""
    state = _load_state()
    for key, value in changes.items():
        if value is None:
            state.pop(key, None)
        else:
            state[key] = value
    _save_state(state)


# ── last use ──


def touch() -> None:
    """Record an Agent Reach use of the browser (resets the idle timer)."""
    make_private_dir(browser_root())
    path = _last_used_path()
    # Create-if-missing without a rename: concurrent callers on Windows cannot replace a file another one holds.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if sys.platform != "win32" and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)  # tighten a pre-existing loose file too
    finally:
        os.close(fd)
    os.utime(path)


def last_used() -> Optional[float]:
    try:
        return _last_used_path().stat().st_mtime
    except OSError:
        return None


# Generic activity signal only: no site selectors, content or credentials.
_ACTIVITY = """(() => {
  if (!window.__reachActivityInstalled) {
    window.__reachActivityInstalled = true;
    window.__reachLastInput = 0;
    for (const name of ['pointerdown', 'keydown', 'wheel', 'touchstart'])
      addEventListener(name, event => {
        if (event.isTrusted) window.__reachLastInput = Date.now();
      }, {capture: true, passive: true});
  }
  return window.__reachLastInput;
})()"""


def observe_activity() -> None:
    """Poll trusted human input and remember origins for later site-only logout."""
    from . import cdp
    origins = set(_load_state().get("visited_origins", []))
    before = set(origins)
    for target in cdp._json("/json/list") or []:
        if target.get("type") != "page":
            continue
        parsed = urllib.parse.urlsplit(target.get("url", ""))
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            origins.add(f"{parsed.scheme}://{parsed.netloc}")
        result = cdp.call("Runtime.evaluate", {"expression": _ACTIVITY, "returnByValue": True},
                          target_id=target.get("id")) or {}
        value = result.get("result", {}).get("value")
        if isinstance(value, (int, float)) and (last_used() or 0) < value / 1000 <= time.time() + 1:
            touch()
    if origins != before:
        update_state(visited_origins=sorted(origins))


# ── cross-process locks ──


def _open_lock(path: Path) -> int:
    from . import state as ledger
    make_private_dir(path.parent)
    ledger.remember_path(path, "browser lock")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags, 0o600)
    if sys.platform != "win32" and hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)
    return fd


def try_lock(fd: int) -> bool:
    """Take an exclusive lock on `fd` without blocking."""
    try:
        if sys.platform == "win32":
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


@contextlib.contextmanager
def _locked(path: Path, wait: float) -> Iterator[None]:
    """Hold an exclusive lock on `path`; ReachError after `wait` seconds."""
    fd = _open_lock(path)
    try:
        deadline = time.monotonic() + wait
        while not try_lock(fd):
            if time.monotonic() >= deadline:
                from .result import UPSTREAM_BROKEN, ReachError

                raise ReachError(UPSTREAM_BROKEN, "another Agent Reach process is still starting the browser")
            time.sleep(0.2)
        yield
    finally:
        os.close(fd)  # closing releases the lock


def start_lock(wait: float = _LOCK_WAIT):
    """Serializes launching (and idle-closing) the browser across processes.

    Lock ordering (also documented in SECURITY.md and agent_reach.config):
    ``start_lock`` is always taken before the config transaction lock,
    never the reverse. ``configure proxy-ca-sha256`` holds this lock and
    then takes the config transaction lock to persist; ordinary
    ``configure`` keys and other ``Config`` writers take only the config
    transaction lock and never this one, so the two cannot deadlock.
    """
    return _locked(_start_lock_path(), wait)


def watcher_running() -> bool:
    fd = _open_lock(watcher_lock_path())
    try:
        return not try_lock(fd)
    finally:
        os.close(fd)


def wait_for(check: Callable[[], bool], seconds: float, interval: float = 1.0) -> bool:
    deadline = time.monotonic() + seconds
    while True:
        if check():
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval)


# ── downloads ──


def _fetch(url: str, timeout: float = 30.0) -> bytes:
    """GET `url` (honours the OS / env proxy settings)."""
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _download(url: str, dest: Path, timeout: float = 60.0) -> None:
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest, "wb") as out:
        shutil.copyfileobj(resp, out, 1 << 20)


def _unzip(archive: Path, dest: Path) -> None:
    """Extract keeping symlinks and exec bits (a Chrome .app is full of both)."""
    if platform.system() == "Darwin" and shutil.which("ditto"):
        subprocess.run(["ditto", "-x", "-k", str(archive), str(dest)], check=True, capture_output=True, timeout=600)
        return
    root = dest.resolve()
    with zipfile.ZipFile(archive) as zf:
        for info in zf.infolist():
            target = (dest / info.filename).resolve()
            if target != root and root not in target.parents:
                raise ValueError(f"unsafe path in archive: {info.filename}")
            mode = info.external_attr >> 16
            if (mode & 0o170000) == 0o120000:  # symlink
                target.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(zf.read(info).decode("utf-8"), target)
                continue
            zf.extract(info, dest)
            if mode & 0o111 and not info.is_dir():
                os.chmod(target, (mode & 0o777) | 0o600)


# ── Chrome ──


def _system_chrome() -> Optional[str]:
    system = platform.system()
    candidates: List[Optional[str]] = []
    if system == "Darwin":
        candidates = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    elif system == "Windows":
        for env in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            base = os.environ.get(env)
            if base:
                candidates.append(os.path.join(base, "Google", "Chrome", "Application", "chrome.exe"))
    else:
        candidates = [c for n in ("google-chrome", "google-chrome-stable", "chromium") if (c := shutil.which(n)) is not None]
    return next((c for c in candidates if c and os.path.exists(c)), None)








def chrome_binary() -> Optional[str]:
    """Offline lookup; never starts a browser or downloads anything."""
    selected = _load_state().get("executable")
    if selected and Path(selected).is_file():
        return selected
    return _system_chrome()


def ensure_chrome(*, retry_cloak: bool = False) -> str:
    """Prepare CloakBrowser, falling back only to an installed system Chrome."""
    from .result import NEED_SETUP, ReachError

    selected = chrome_binary()
    state = _load_state()
    backend = state.get("backend")
    launcher = state.get("launcher_python")
    launcher_ready = backend != "cloakbrowser" or (launcher and Path(launcher).is_file())
    if selected and backend and launcher_ready and not retry_cloak:
        return selected
    from agent_reach.backends import cloak
    try:
        installed = cloak.setup()
    except ReachError as exc:
        fallback = _system_chrome()
        if not fallback:
            raise ReachError(exc.code, f"CloakBrowser could not be installed: {exc.message}",
                             hint=exc.hint or "Check the download/proxy connection, or install Chrome, then run agent-reach browser setup.") from exc
        update_state(backend="chrome", executable=fallback, launcher_python=None,
                     fallback_reason=f"{exc.code}: {exc.message}")
        return fallback
    except OSError as exc:
        fallback = _system_chrome()
        if not fallback:
            raise ReachError(NEED_SETUP, f"CloakBrowser could not be installed: {exc}",
                             hint="Check the download/proxy connection, or install Chrome, then run agent-reach browser setup.") from exc
        update_state(backend="chrome", executable=fallback, launcher_python=None,
                     fallback_reason=f"CloakBrowser installation/download failed: {exc}")
        return fallback
    update_state(backend="cloakbrowser", executable=installed["executable"],
                 launcher_python=installed["python"], fallback_reason=None)
    return installed["executable"]


def can_load_extension() -> bool:
    """Cloak loads extensions everywhere; system Chrome uses pipe loading on POSIX."""
    return _load_state().get("backend") == "cloakbrowser" or sys.platform != "win32"


def chrome_argv(exe: str, url: str, *, pipe: bool, headless: bool = True,
                proxy_server: Optional[str] = None) -> List[str]:
    """Chrome argv; `proxy_server` overrides the configured proxy endpoint.

    The watcher passes the loopback relay address here for authenticated
    proxies ("" forces no proxy flag). Without an override only the
    scheme/host/port of the configured proxy is used: --proxy-server cannot
    carry credentials or a per-session token, which is exactly why the
    relay exists and why it cannot authenticate its caller (see SECURITY.md).
    """
    argv = [
        exe,
        "--remote-debugging-address=127.0.0.1",
        f"--remote-debugging-port={CDP_PORT}",
        f"--user-data-dir={profile_dir()}",
        "--no-first-run",
        "--no-default-browser-check",
    ]
    if headless:
        argv += ["--headless=new"]
    if proxy_server is not None:
        if proxy_server:
            argv += [f"--proxy-server={proxy_server}",
                     "--proxy-bypass-list=localhost;127.0.0.1;[::1]"]
    else:
        proxy = browser_proxy()
        if proxy:
            # Chrome flags cannot carry proxy credentials; pass only
            # scheme/host/port. Authenticated proxies must go through the
            # watcher's relay (proxy_server override) or be refused.
            parsed = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
            if parsed.hostname and parsed.port:
                host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
                argv += [f"--proxy-server={parsed.scheme}://{host}:{parsed.port}",
                         "--proxy-bypass-list=localhost;127.0.0.1;[::1]"]
    if pipe:
        argv += ["--remote-debugging-pipe", "--enable-unsafe-extension-debugging"]
    if os.environ.get("AGENT_REACH_TEST_MOCK_KEYCHAIN") == "1":
        # Tests only (temp HOME has no login keychain). Never for real users: it changes the cookie key.
        argv += ["--use-mock-keychain", "--password-store=basic"]
    return argv + [url]


# ── OpenCLI extension ──


def extension_version() -> Optional[str]:
    try:
        return json.loads((extension_dir() / "manifest.json").read_text("utf-8")).get("version")
    except (OSError, ValueError):
        return None


def refresh_extension(*, upgrade: bool = False) -> dict:
    """Install the pinned OpenCLI extension release (see OPENCLI_* constants).

    The downloaded zip must match the pinned SHA-256 or it is refused.
    Keeps the current copy when GitHub is unreachable; raises only if there is none.
    Returns {"version", "updated"}. A running browser is closed before files change.
    """
    from .result import UPSTREAM_BROKEN, ReachError

    current = extension_version()
    if current and not upgrade:
        return {"version": current, "updated": False}
    try:
        release = json.loads(_fetch(OPENCLI_RELEASE_API))
        asset = next(a for a in release.get("assets", []) if a.get("name") == OPENCLI_EXTENSION_ASSET)
    except Exception as exc:  # noqa: BLE001
        if current:
            return {"version": current, "updated": False}
        raise ReachError(UPSTREAM_BROKEN, f"could not find the OpenCLI extension release: {exc}") from None
    state = _load_state()
    if current and state.get("extension_asset") == asset["name"]:
        return {"version": current, "updated": False}
    from . import state as ledger
    make_private_dir(browser_root())
    ledger.remember_path(extension_dir(), "OpenCLI extension")
    work = Path(tempfile.mkdtemp(prefix=".extension-", dir=browser_root()))
    try:
        archive = work / "extension.zip"
        _download(asset["browser_download_url"], archive)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if digest != OPENCLI_EXTENSION_SHA256:
            raise ValueError(f"extension checksum mismatch: got {digest}, pinned {OPENCLI_EXTENSION_SHA256}")
        unpacked = work / "unpacked"
        unpacked.mkdir()
        _unzip(archive, unpacked)
        manifest = next(unpacked.rglob("manifest.json"), None)
        if manifest is None:
            raise ValueError("no manifest.json in the extension zip")
        version = json.loads(manifest.read_text("utf-8")).get("version")
        if version != OPENCLI_EXTENSION_VERSION:
            raise ValueError(f"extension version {version} != pinned {OPENCLI_EXTENSION_VERSION}")
        if current and version == current:
            update_state(extension_asset=asset["name"], extension_version=version)
            return {"version": version, "updated": False}
        if is_running():
            stop()  # never swap files under a running extension; the next launch loads the new one
        shutil.rmtree(extension_dir(), ignore_errors=True)
        os.replace(manifest.parent, extension_dir())
        tighten_private_tree(extension_dir())
    except ReachError:
        raise
    except Exception as exc:  # noqa: BLE001
        if current and extension_version():
            return {"version": current, "updated": False}
        raise ReachError(UPSTREAM_BROKEN, f"could not install the OpenCLI extension: {exc}") from None
    finally:
        shutil.rmtree(work, ignore_errors=True)
    update_state(extension_asset=asset["name"], extension_version=version)
    return {"version": version, "updated": True}


# ── process ──


def is_running() -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", CDP_PORT)) == 0


def _detach_kwargs() -> dict:
    # Run from our own folder: `python -m` puts the cwd first on sys.path, so a stray
    # agent_reach/ folder where the user ran the command would shadow the installed package.
    root = browser_root()
    make_private_dir(root)
    if sys.platform == "win32":
        return {"cwd": str(root), **windows_hidden_kwargs()}
    return {"cwd": str(root), "start_new_session": True}



_PROXY_ENV_ALL = _PROXY_ENV_VARS + ("REACH_BROWSER_PROXY",)


def _watcher_env() -> dict:
    """Environment for the watcher/browser processes, proxy credentials removed.

    The authenticated proxy URI is handed over through a one-shot 0600 file
    (see `_write_proxy_handoff`) instead of the process environment, where
    any same-account process could read it. The authorized CA fingerprint
    is not a secret and travels as a plain variable so the watcher can
    give the browser its dedicated HOME.
    """
    env = {k: v for k, v in os.environ.items() if k not in _PROXY_ENV_ALL}
    env["PYTHONPATH"] = str(Path(__file__).parents[2])
    env["CLOAKBROWSER_AUTO_UPDATE"] = "false"
    env["REACH_BROWSER_PORT"] = str(CDP_PORT)
    env["CLOAKBROWSER_CACHE_DIR"] = str(browser_root().parent / "cloak-binaries")
    fingerprint = proxy_ca_fingerprint()
    if fingerprint:
        env["REACH_BROWSER_CA_SHA256"] = fingerprint
    else:
        env.pop("REACH_BROWSER_CA_SHA256", None)
    # Approved cleartext endpoints are not secret; hand the effective
    # (env-over-config) list to the watcher, which may run under a Python
    # without yaml and so cannot read the config itself.
    endpoints = proxy_plaintext_local_endpoints()
    env.pop("AGENT_REACH_PROXY_ALLOW_PLAINTEXT_LOCAL", None)
    if endpoints:
        env["REACH_BROWSER_PROXY_PLAINTEXT_LOCAL"] = format_plaintext_local_endpoints(endpoints)
    else:
        env.pop("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL", None)
    return env


def proxy_has_credentials(proxy: str) -> bool:
    if not proxy:
        return False
    parsed = urllib.parse.urlsplit(proxy if "://" in proxy else "http://" + proxy)
    return bool(parsed.username)


def _remove_handoff(path) -> bool:
    """Delete a proxy credential handoff file; warn (no credential value) on failure.

    Deletion failure is never silently ignored: the file holds the proxy
    URI with credentials, so a leftover is named on stderr for manual
    removal and retried by `_cleanup_stale_handoffs` at the next launch.
    Returns True when the file is gone.
    """
    try:
        Path(path).unlink(missing_ok=True)
    except OSError as exc:
        print(f"warning: could not delete proxy credential handoff file "
              f"{path} ({exc.strerror or exc}); it contains proxy "
              f"credentials — delete it manually", file=sys.stderr, flush=True)
        return False
    return True


def _cleanup_stale_handoffs() -> None:
    """Remove handoff files left by an earlier failed deletion, before launch.

    Caller holds start_lock() and no session is running, so any
    `.proxy-handoff-*` file is a leftover, never a live watcher's. One
    that still cannot be deleted blocks the launch with an explicit
    error instead of accumulating credential files unnoticed.
    """
    from .result import UPSTREAM_BROKEN, ReachError

    root = browser_root()
    if not root.is_dir():
        return
    for stale in sorted(root.glob(".proxy-handoff-*")):
        if not _remove_handoff(stale):
            raise ReachError(
                UPSTREAM_BROKEN,
                "a stale proxy credential handoff file could not be "
                f"deleted ({stale}); refusing to launch until it is "
                "removed manually")


def _write_proxy_handoff(proxy: str) -> Optional[Path]:
    """Write the proxy URI to a one-shot 0600 file for the watcher to consume."""
    if not proxy:
        return None
    make_private_dir(browser_root())
    fd, name = tempfile.mkstemp(prefix=".proxy-handoff-", dir=browser_root())
    try:
        if sys.platform != "win32" and hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(proxy)
    except BaseException:
        _remove_handoff(name)
        raise
    return Path(name)


def _launch(url: str, *, headless: bool = True) -> None:
    """Start the dedicated browser. Caller holds start_lock().

    The watcher launches Cloak through its public SDK on every OS. System
    Chrome fallback uses pipe loading on POSIX and Web Store loading on Windows.
    """
    from .result import UPSTREAM_BROKEN, ReachError

    if is_running():
        raise ReachError(UPSTREAM_BROKEN, "The dedicated debugging port is already in use; no browser was changed")
    _cleanup_stale_handoffs()  # recycle leftovers from a failed deletion; explicit error if stuck
    exe = ensure_chrome()
    ensure_proxy_ca_trusted()
    _prepare_shared_profile()
    make_private_dir(profile_dir())
    from . import state as ledger
    ledger.remember_path(profile_dir(), "dedicated browser profile")
    for name in ("watcher.log", "session.json", "last_used", "watcher.lock", "start.lock", "session.lock"):
        ledger.remember_path(browser_root() / name, "browser lifecycle")
    # Record the CA authorization this session starts under, so a later
    # revocation/rotation can prove the session predates it (see
    # session_ca_stale) instead of reusing its loaded trust store.
    update_state(started_at=time.time(), headless=headless,
                 ca_session_fingerprint=proxy_ca_fingerprint() or "",
                 ca_session_generation=ca_config_generation())
    if not can_load_extension():
        # Windows system-Chrome fallback: no watcher owns a relay here, and
        # --proxy-server cannot carry credentials. Refuse an authenticated
        # proxy explicitly instead of silently launching without its auth
        # (which would fail per-site or, worse, look like a direct connect).
        if proxy_has_credentials(browser_proxy()):
            from .result import NEED_SETUP

            raise ReachError(
                NEED_SETUP,
                "authenticated proxies are not supported by the Windows "
                "system-Chrome fallback; the browser was not launched",
                hint="Use the CloakBrowser backend (agent-reach browser setup) "
                     "or an unauthenticated proxy for this fallback.")
        subprocess.Popen(chrome_argv(exe, url, pipe=False, headless=headless), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, **_detach_kwargs())
        if not wait_for(is_running, START_WAIT):
            raise ReachError(UPSTREAM_BROKEN, f"the Agent Reach browser did not open within {START_WAIT:.0f}s")
        _spawn_watcher()
        return
    if not extension_version():
        with contextlib.suppress(ReachError):
            refresh_extension()  # offline: open without it; the OpenCLI wait reports the problem
    # A watcher still exiting from the last browser holds its lock for a moment; the new one waits for it.
    log_fd = os.open(watcher_log_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
    if sys.platform != "win32" and hasattr(os, "fchmod"):
        os.fchmod(log_fd, 0o600)
    _launch_env = _watcher_env()
    _handoff = _write_proxy_handoff(browser_proxy())
    if _handoff is not None:
        _launch_env["REACH_BROWSER_PROXY_FILE"] = str(_handoff)
    proc = None
    spawn_error = None
    handoff_left = False
    try:
        with os.fdopen(log_fd, "wb") as log:
            proc = subprocess.Popen(
                [_load_state().get("launcher_python") or sys.executable, "-m", "agent_reach.runtime.browser_watcher",
                 "--launch", url, "--chrome", exe, *(["--cloak"] if _load_state().get("backend") == "cloakbrowser" else []),
                 *([] if headless else ["--headed"])],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                env=_launch_env, **_detach_kwargs(),
            )
    except OSError as exc:
        # Configured proxy + failed spawn is a startup failure, never a
        # silent direct launch; the credential handoff file is removed by
        # the finally below either way, and the error raised after it
        # names any leftover for manual removal.
        spawn_error = exc
    finally:
        # Spawn failure, or a watcher that already exited before taking
        # over, must not leave the credential handoff on disk. A live
        # watcher consumes (reads + deletes) it before launching anything;
        # the failure path below removes any leftover after the wait.
        # A deletion failure warns (no credential value) and the leftover
        # is recycled by _cleanup_stale_handoffs at the next launch.
        if _handoff is not None and (proc is None or proc.poll() is not None):
            handoff_left = not _remove_handoff(_handoff)
    if spawn_error is not None:
        raise ReachError(
            UPSTREAM_BROKEN,
            "the Agent Reach browser watcher could not start: "
            f"{spawn_error.strerror or spawn_error}"
            + ("; the proxy credential handoff file could not be deleted "
               "and must be removed manually (see warning)"
               if handoff_left else "")) from None
    assert proc is not None  # spawn succeeded; spawn_error above covers failure
    if not wait_for(lambda: is_running() or proc.poll() is not None, START_WAIT, interval=0.2) or not is_running():
        handoff_left = _handoff is not None and not _remove_handoff(_handoff)
        tail = _startup_failure_detail()
        raise ReachError(
            UPSTREAM_BROKEN,
            "the Agent Reach browser did not open" + (f": {tail}" if tail else "")
            + ("; the proxy credential handoff file could not be deleted "
               "and must be removed manually (see warning)" if handoff_left else ""))


def _spawn_watcher() -> None:
    """Windows: start the detached idle watcher for an already-open browser unless one runs."""
    if watcher_running():
        return
    subprocess.Popen(
        [sys.executable, "-m", "agent_reach.runtime.browser_watcher"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **_detach_kwargs(),
    )
    # Hold start_lock until the watcher owns its lock, so a racing launch sees it.
    wait_for(watcher_running, 5.0, interval=0.1)


def _prepare_shared_profile() -> None:
    """Keep the old Chrome profile recoverable when changing browser engines."""
    selected = _load_state()
    if (selected.get("backend") != "cloakbrowser" or selected.get("profile_backend") == "cloakbrowser"
            or not profile_dir().is_dir()):
        return
    if not (browser_root() / "session.json").is_file() and _system_chrome():
        # An older Reach may have saved only Chrome's encrypted Cookie database.
        # Briefly open that Reach-owned profile to export it, never a personal profile.
        try:
            update_state(backend="chrome", executable=_system_chrome(), launcher_python=None)
            _launch("about:blank")
            save_session()
            stop()
        finally:
            update_state(backend=selected.get("backend"), executable=selected.get("executable"),
                         launcher_python=selected.get("launcher_python"))
    backup = browser_root() / ("profile-before-cloak-" + str(time.time_ns()))
    profile_dir().rename(backup)
    from . import state as ledger
    ledger.remember_path(backup, "previous dedicated profile backup")
    update_state(profile_backend="cloakbrowser", profile_backup=str(backup))


def _remaining_start_wait() -> float:
    """How long a browser that is open but not ready yet still gets."""
    started = _load_state().get("started_at") or 0.0
    return max(_RUNNING_GRACE, started + START_WAIT - time.time())


def _close_for_restart() -> None:
    from .result import UPSTREAM_BROKEN, ReachError
    if not stop() or not wait_for(lambda: not watcher_running(), 20.0, interval=0.1):
        raise ReachError(UPSTREAM_BROKEN, "Could not close the owned browser safely; saved profile retained")


def start(url: str = "about:blank") -> None:
    """Explicit human login: show a window using the same saved profile."""
    touch()
    with start_lock():
        if is_running():
            _require_owned()
            if session_ca_stale():
                # Pre-revocation/rotation session: its loaded trust store
                # predates the current authorization, so even a visible
                # login window is closed and relaunched under the new one.
                _close_for_restart()
            elif not _load_state().get("headless", False):
                open_url(url)
                return
            else:
                _close_for_restart()
        _launch(url, headless=False)


def ensure_running(context: Optional[str] = None) -> None:
    """Prepare/reopen the shared browser; repair one lost Bridge connection."""
    from .clock import off_the_clock
    from .result import NEED_SETUP, UPSTREAM_BROKEN, ReachError
    if is_running() and session_ca_stale():
        # Never reuse a session launched before a CA revocation/rotation:
        # it still trusts what it loaded at startup. Close it (verified)
        # and fall through to a fresh launch under the current
        # authorization; failure to close is an explicit error, not reuse.
        with start_lock():
            if is_running() and session_ca_stale():
                _close_for_restart()
    if is_running():
        _require_owned()  # a visible login window is used as-is, never closed for a query
        own = dedicated_context()
        if own and own != bound_context() and own in connected_contexts():
            update_state(opencli_context=own)  # repair a record that points at another Chrome
            context = own
    if context is None:
        context = bound_context()
        if not context:
            setup()
            return
    touch()
    def ready():
        return is_running() and context in connected_contexts()
    if ready() and not session_ca_stale():
        return
    with off_the_clock():
        with start_lock():
            if is_running() and session_ca_stale():
                _close_for_restart()  # became stale while waiting for the lock
            if can_load_extension() and is_running() and not watcher_running():
                stop()  # only a verified Reach-owned orphan may be replaced
            if not is_running():
                _launch("about:blank")
            if wait_for(ready, _remaining_start_wait()):
                touch()
                return
            if not is_running():
                raise ReachError(UPSTREAM_BROKEN, "The dedicated browser closed during startup")
            automatic = can_load_extension()
        if automatic:
            # setup owns its own lock; never recurse while holding start_lock.
            setup()
        else:
            raise ReachError(NEED_SETUP, "Enable the OpenCLI extension in the dedicated Chrome fallback",
                             hint="Run agent-reach browser setup; no website login has been requested.")
    touch()


def stop(timeout: float = 10.0) -> bool:
    """Close the dedicated browser: CDP Browser.close, then terminate. True if it is closed."""
    if not is_running():
        return True
    _require_owned()
    from . import cdp

    save_session()
    info = cdp.call("SystemInfo.getProcessInfo") or {}
    pid = next((p.get("id") for p in info.get("processInfo", []) if p.get("type") == "browser"), None)
    cdp.call("Browser.close")
    if wait_for(lambda: not is_running(), timeout, interval=0.2):
        return True
    if pid:
        with contextlib.suppress(OSError):
            os.kill(int(pid), signal.SIGTERM)
    return wait_for(lambda: not is_running(), 5.0, interval=0.2)


def open_url(url: str) -> None:
    """Open a new tab in the running dedicated browser."""
    _require_owned()
    req = urllib.request.Request(f"{CDP_URL}/json/new?{urllib.parse.quote(url, safe='')}", method="PUT")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # loopback: never proxy
    with opener.open(req, timeout=5):
        pass


def _profile_pids() -> List[int]:
    """Processes started with our --user-data-dir (Chrome and its helpers)."""
    if sys.platform == "win32":
        return []
    try:
        out = subprocess.run(["ps", "-axww", "-o", "pid=,command="], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    flag = f"--user-data-dir={profile_dir()}"
    pids = []
    for line in out.splitlines():
        pid, _, cmd = line.strip().partition(" ")
        if pid.isdigit() and int(pid) != os.getpid() and (flag + " " in cmd + " "):
            pids.append(int(pid))
    return pids


def _require_owned() -> None:
    """Do not navigate or close an unrelated browser occupying our fixed port."""
    if not watcher_running() and not _profile_pids():
        from .result import NEED_SETUP, ReachError
        raise ReachError(
            NEED_SETUP, f"Port {CDP_PORT} belongs to an unmanaged browser",
            hint=f"Close that debugging session, or move Agent Reach to a free port: "
                 f"`agent-reach configure browser-port <port>` (current {CDP_PORT}).")


def save_session() -> None:
    """Serialize snapshot reads/writes with logout so an old snapshot cannot revive it."""
    with _locked(browser_root() / "session.lock", wait=5.0):
        _save_session_unlocked()


def _save_session_unlocked() -> None:
    from . import cdp
    result = cdp.call("Storage.getCookies")
    if result is not None:
        atomic_write_private_text(browser_root() / "session.json", json.dumps(result))


def restore_session() -> None:
    from . import cdp
    try:
        text = read_small_text_no_follow(browser_root() / "session.json", max_bytes=2 * 1024 * 1024)
        rows = json.loads(text or "{}").get("cookies", [])
    except (OSError, ValueError, PrivatePathError):
        return
    existing = cdp.call("Storage.getCookies")
    if existing is None:
        return
    keys = {(c["name"], c["domain"], c.get("path", "/")) for c in existing.get("cookies", [])}
    allowed = {"name", "value", "domain", "path", "secure", "httpOnly", "sameSite", "expires"}
    missing = [{k: v for k, v in row.items() if k in allowed} for row in rows
               if isinstance(row, dict) and row.get("name") and row.get("domain")
               and (row["name"], row["domain"], row.get("path", "/")) not in keys
               and isinstance(row.get("expires", -1), (int, float))
               and (row.get("expires", -1) <= 0 or row["expires"] > time.time())]
    if missing and cdp.call("Storage.setCookies", {"cookies": missing}) is None:
        from .result import UPSTREAM_BROKEN, ReachError
        raise ReachError(UPSTREAM_BROKEN, "Saved login could not be restored; the saved session was retained")
    update_state(restored_cookies=len(missing))


def clear_site(domains: List[str]) -> int:
    from .browser_binding import exclusive_browser
    with exclusive_browser():
        return _clear_site(domains)


def _clear_site(domains: List[str]) -> int:
    """Delete the dedicated browser's cookies for `domains` (and subdomains); returns how many.

    Opens the browser if it is closed; does nothing when it was never used.
    """
    if not domains or not (is_running() or profile_dir().is_dir()):
        return 0

    ensure_running()
    with _locked(browser_root() / "session.lock", wait=5.0):
        return _clear_running_site(domains)


def _clear_running_site(domains: List[str]) -> int:
    from . import cdp
    from .result import UPSTREAM_BROKEN, ReachError
    # Stop the removed site's open pages from refreshing its login in memory.
    targets = cdp._json("/json/list")
    cookies = cdp.call("Storage.getCookies")
    if not isinstance(targets, list) or cookies is None:
        raise ReachError(UPSTREAM_BROKEN, "Could not inspect site data; login cleanup is incomplete")
    pages = [t for t in targets if t.get("type") == "page"]
    closing = [t for t in pages if any(cdp.domain_matches(urllib.parse.urlsplit(t.get("url", "")).hostname or "", d) for d in domains)]
    page_origins = {urllib.parse.urlsplit(t["url"]).scheme + "://" + urllib.parse.urlsplit(t["url"]).netloc
                    for t in closing if urllib.parse.urlsplit(t["url"]).scheme in {"http", "https"}}
    visited = set(_load_state().get("visited_origins", []))
    page_origins |= {o for o in visited if any(cdp.domain_matches(urllib.parse.urlsplit(o).hostname or "", d) for d in domains)}
    if closing and len(closing) == len(pages):
        if cdp.call("Target.createTarget", {"url": "about:blank"}) is None:
            raise ReachError(UPSTREAM_BROKEN, "Could not retain the shared browser while logging out")
    for target in closing:
        if cdp.call("Target.closeTarget", {"targetId": target["id"]}) is None:
            raise ReachError(UPSTREAM_BROKEN, "Could not close the removed site's page")
    doomed = [c for c in cookies.get("cookies", [])
              if any(cdp.domain_matches(c.get("domain", ""), d) for d in domains)]
    keys = ("name", "domain", "path", "secure", "httpOnly", "sameSite", "partitionKey", "sourceScheme", "sourcePort")
    expired = [{**{k: c[k] for k in keys if k in c}, "value": "", "expires": 1} for c in doomed]
    if expired and cdp.call("Storage.setCookies", {"cookies": expired}) is None:
        from .result import UPSTREAM_BROKEN, ReachError
        raise ReachError(UPSTREAM_BROKEN, "Could not clear this site's cookies in the dedicated browser")
    hosts = {d.lstrip(".") for d in domains} | {c["domain"].lstrip(".") for c in doomed}
    # Include the site's conventional www origin even when no www cookie exists.
    hosts |= {"www." + d.lstrip(".") for d in domains}
    origins = page_origins | {scheme + h for h in hosts for scheme in ("https://", "http://")}
    for origin in origins:
        if cdp.call("Storage.clearDataForOrigin", {"origin": origin,
                    "storageTypes": "all"}, page=True) is None:
            raise ReachError(UPSTREAM_BROKEN, "Could not clear this site's browser storage; channel retained")
    _save_session_unlocked()
    after = cdp.call("Storage.getCookies")
    if after is None or any(any(cdp.domain_matches(c.get("domain", ""), d) for d in domains) for c in after.get("cookies", [])):
        raise ReachError(UPSTREAM_BROKEN, "Site login cleanup could not be verified; channel retained")
    update_state(visited_origins=sorted(visited - origins))
    left = {(c.get("name"), c.get("domain"), c.get("path")) for c in after.get("cookies", [])}
    return sum((c.get("name"), c.get("domain"), c.get("path")) not in left for c in doomed)


def delete_profile() -> bool:
    """Remove recorded browser artifacts only, preserving unknown files."""
    from . import state as ledger
    root = browser_root()
    if not root.exists():
        return False
    paths = [root.parent / n for n in ledger.load().get("owned_paths", {})
             if n.startswith("browser/") and ".." not in Path(n).parts]
    if not paths:
        return False
    if not stop():
        from .result import UPSTREAM_BROKEN, ReachError
        raise ReachError(UPSTREAM_BROKEN, "The dedicated browser could not close; its files were retained")
    wait_for(lambda: not watcher_running(), 20.0, interval=0.2)
    paths = [root.parent / n for n in ledger.load().get("owned_paths", {})
             if n.startswith("browser/") and ".." not in Path(n).parts]
    for path in sorted(paths, key=lambda p: len(p.parts), reverse=True):
        from agent_reach.utils.paths import ensure_no_symlink_path
        ensure_no_symlink_path(path.parent, "browser artifact parent")
        if path.is_file() or path.is_symlink():
            path.unlink(missing_ok=True)
        elif path.is_dir():
            shutil.rmtree(path)
    try:
        root.rmdir()
    except OSError:
        pass
    return not root.exists()


# ── OpenCLI binding ──


def connected_contexts() -> List[str]:
    """OpenCLI Browser Bridge profiles connected right now."""
    from . import bridge

    current = bridge.require_compatible()
    return [p["contextId"] for p in current.get("profiles", []) if p.get("extensionConnected")]


def bound_context() -> Optional[str]:
    """The OpenCLI profile recorded as the dedicated browser, or None."""
    return _load_state().get("opencli_context") or None


# Key the OpenCLI extension uses to persist its profile id inside each browser profile.
_CONTEXT_ID_KEY = "opencli_context_id_v1"


def dedicated_context() -> Optional[str]:
    """The OpenCLI profile id saved inside the running dedicated browser, read over its own CDP port.

    Read from the dedicated profile itself, so another Chrome connecting at
    the same moment can never be mistaken for it.
    """
    if not is_running():
        return None
    from . import cdp

    return cdp.extension_value(_CONTEXT_ID_KEY)


def bind() -> dict:
    """Record the dedicated browser's OpenCLI profile once its extension is connected."""
    own = dedicated_context()
    if own and own in connected_contexts():
        if own != bound_context():
            update_state(opencli_context=own)
        return {"status": "ready", "context": own}
    return {"status": "waiting_for_extension"}


def setup(*, retry_cloak: bool = False, headless: bool = True) -> dict:
    """Make the dedicated browser ready with the OpenCLI extension loaded and bound; returns status().

    macOS/Linux: fully automatic. Windows: opens the Web Store page and waits for the user's click.
    Needs `opencli` installed (binding reads `opencli profile list`).
    """
    from .clock import off_the_clock

    with off_the_clock():
        if retry_cloak:
            ensure_chrome(retry_cloak=True)
        else:
            ensure_chrome()
        if not can_load_extension() and not bound_context():
            return _setup_from_store()
        if can_load_extension():
            refresh_extension()
        touch()
        with start_lock():
            state = _load_state()
            visible = is_running() and state.get("headless") is False
            if (is_running() and watcher_running() and not session_ca_stale()
                    and state.get("running_backend") == state.get("backend")
                    and (state.get("headless") == headless or visible)):
                if bind()["status"] == "ready":
                    return status()
                if visible:
                    from .result import ReachError
                    raise ReachError("BUSY", "A login window is open in the Agent Reach browser",
                                     hint="Wait until the user says they finished logging in; do not close the window.")
            _close_for_restart()  # release profile and watcher before switching modes
            _launch("about:blank", headless=headless)

            def connected() -> bool:
                if not is_running() and not watcher_running():
                    from .result import UPSTREAM_BROKEN, ReachError
                    raise ReachError(UPSTREAM_BROKEN, "The dedicated browser exited before its extension connected",
                                     hint=f"Browser launch failed; inspect {watcher_log_path()}. No login was requested.")
                return bind()["status"] == "ready"

            if not wait_for(connected, _remaining_start_wait(), interval=0.5):
                from .result import UPSTREAM_BROKEN, ReachError

                raise ReachError(
                    UPSTREAM_BROKEN, "the OpenCLI extension did not connect to OpenCLI in the Agent Reach browser",
                    hint=f"Details: {watcher_log_path()}. Check `opencli profile list` works.",
                )
        touch()
        return status()


def _setup_from_store() -> dict:
    from agent_reach.backends.opencli import OPENCLI_EXTENSION_URL

    from .result import NEED_SETUP, ReachError

    touch()
    result = bind()
    if result["status"] == "waiting_for_extension":
        start(OPENCLI_EXTENSION_URL)
        found = wait_for(lambda: result.update(bind()) or result["status"] != "waiting_for_extension", _STORE_WAIT)
        if not found:
            raise ReachError(
                NEED_SETUP, "waiting for the OpenCLI extension in the Agent Reach browser",
                hint="Ask the user to click 'Add to Chrome' in the window that just opened, then run `agent-reach browser setup` again.",
            )
    if result["status"] != "ready":
        raise ReachError(NEED_SETUP, "waiting for the OpenCLI extension in the Agent Reach browser",
                         hint="Run `agent-reach browser setup` again after the extension is added.")
    return status()


def status() -> dict:
    ctx = bound_context()
    running = is_running()
    connected = None
    if ctx and running:
        try:
            connected = ctx in connected_contexts()
        except Exception:  # noqa: BLE001 - status must never raise
            connected = False
    return {
        "profile_dir": str(profile_dir()),
        "chrome": chrome_binary(),
        "backend": _load_state().get("backend"),
        "fallback_reason": _load_state().get("fallback_reason"),
        "extension_version": extension_version(),
        "running": running,
        "headless": _load_state().get("headless") if running else None,
        "opencli_context": ctx,
        "opencli_connected": connected,
        "idle_close_after_s": int(IDLE_LIMIT),
        "bridge_note": _load_state().get("bridge_note"),
    }


def setup_problems() -> List[str]:
    """What blocks browser-login channels right now (offline checks only).

    macOS/Linux set the browser up by themselves on first use, so nothing blocks there.
    """
    if not can_load_extension() and not bound_context():
        return ["Agent Reach browser not set up: run `agent-reach browser setup`"]
    return []
