# -*- coding: utf-8 -*-
"""Dedicated-browser proxy: saved config first, environment fallback."""

import pytest

from agent_reach.runtime import browser

_PROXY_VARS = ("https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY",
               "http_proxy", "HTTP_PROXY")


@pytest.fixture(autouse=True)
def _clean_proxy_env(monkeypatch):
    for name in _PROXY_VARS:
        monkeypatch.delenv(name, raising=False)


def _fake_config(monkeypatch, saved):
    import agent_reach.config as config_mod

    class FakeConfig:
        def __init__(self, read_only=False):
            pass

        def get(self, key):
            if isinstance(saved, dict):
                return saved.get(key)
            return saved if key == "proxy" else None

    monkeypatch.setattr(config_mod, "Config", FakeConfig)


def test_env_proxy_fallback_priority(monkeypatch):
    _fake_config(monkeypatch, None)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1111")
    monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:2222")
    assert browser.browser_proxy() == "http://127.0.0.1:2222"
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:3333")
    assert browser.browser_proxy() == "http://127.0.0.1:3333"


def test_saved_config_proxy_wins_over_env(monkeypatch):
    _fake_config(monkeypatch, "http://127.0.0.1:7890")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:3333")
    assert browser.browser_proxy() == "http://127.0.0.1:7890"


def test_no_proxy_anywhere_is_empty(monkeypatch):
    _fake_config(monkeypatch, None)
    assert browser.browser_proxy() == ""
    argv = browser.chrome_argv("/chrome", "about:blank", pipe=False)
    assert not any(a.startswith("--proxy-server") for a in argv)


def test_chrome_argv_proxy_server_has_no_credentials(monkeypatch):
    _fake_config(monkeypatch, None)
    monkeypatch.setenv("HTTPS_PROXY", "http://user:secret@127.0.0.1:7890")
    argv = browser.chrome_argv("/chrome", "about:blank", pipe=False)
    assert "--proxy-server=http://127.0.0.1:7890" in argv
    assert not any("secret" in a or "user:" in a for a in argv)


def test_proxy_relay_injects_auth_upstream(monkeypatch):
    import base64
    import socket
    import threading

    from agent_reach.runtime import browser_watcher

    received = {}

    def upstream():
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        received["port"] = server.getsockname()[1]
        conn, _ = server.accept()
        data = b""
        while b"\r\n\r\n" not in data:
            data += conn.recv(4096)
        received["head"] = data
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\nhello")
        conn.close()
        server.close()

    thread = threading.Thread(target=upstream, daemon=True)
    thread.start()
    while "port" not in received:
        pass
    monkeypatch.setenv("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL",
                       f"127.0.0.1:{received['port']}")
    relay_port = browser_watcher._start_proxy_relay(
        f"http://user:secret@127.0.0.1:{received['port']}")
    assert relay_port
    with socket.create_connection(("127.0.0.1", relay_port), timeout=5) as client:
        client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        response = client.recv(4096)
    assert b"200 Connection Established" in response
    expected = base64.b64encode(b"user:secret")
    assert b"Proxy-Authorization: Basic " + expected in received["head"]


def test_proxy_relay_skips_unauthenticated_proxy():
    from agent_reach.runtime import browser_watcher

    assert browser_watcher._start_proxy_relay("http://127.0.0.1:7890") is None
    options = browser_watcher._cloak_proxy_options("http://127.0.0.1:7890")
    assert options["server"] == "http://127.0.0.1:7890"
    assert browser_watcher._cloak_proxy_options(None) is None


def test_pem_certificates_split():
    bundle = "junk\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n" \
             "-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n"
    certs = browser._pem_certificates(bundle)
    assert len(certs) == 2
    assert "AAA" in certs[0] and "BBB" in certs[1]


# ── Dot AR-01 high-risk fixes: CA opt-in + relay constraints ──

@pytest.fixture
def _home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    return tmp_path


def _self_signed(tmp_path):
    import hashlib
    import shutil
    import ssl
    import subprocess

    if not shutil.which("openssl"):
        pytest.skip("openssl unavailable")
    cert = tmp_path / "ca.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout",
                    str(tmp_path / "ca.key"), "-out", str(cert), "-days", "1",
                    "-nodes", "-subj", "/CN=reach-test-ca"],
                   capture_output=True, check=True)
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    return cert, hashlib.sha256(der).hexdigest()


def test_ca_not_imported_by_default(_home, monkeypatch):
    _fake_config(monkeypatch, "http://127.0.0.1:7890")
    monkeypatch.setattr(browser.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("certutil called")))
    assert browser.proxy_ca_fingerprint() is None
    assert browser.ensure_proxy_ca_trusted() is False


def test_ca_fingerprint_mismatch_refused(_home, monkeypatch, tmp_path):
    from agent_reach.runtime.result import ReachError

    cert, _ = _self_signed(tmp_path)
    _fake_config(monkeypatch, "http://127.0.0.1:7890")
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    monkeypatch.setenv("AGENT_REACH_PROXY_CA_SHA256", "0" * 64)
    monkeypatch.setattr(browser.shutil, "which", lambda name: "/usr/bin/certutil")
    calls = []
    monkeypatch.setattr(browser.subprocess, "run", lambda *a, **k: calls.append(a))
    with pytest.raises(ReachError):
        browser.ensure_proxy_ca_trusted()
    assert calls == []  # refused before any certutil invocation


def test_ca_matching_cert_imported_into_dedicated_db(_home, monkeypatch, tmp_path):
    import subprocess as sp

    cert, fingerprint = _self_signed(tmp_path)
    _fake_config(monkeypatch, "http://127.0.0.1:7890")
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    monkeypatch.setenv("AGENT_REACH_PROXY_CA_SHA256",
                       ":".join(fingerprint[i:i + 2] for i in range(0, 64, 2)).upper())
    monkeypatch.setattr(browser.shutil, "which", lambda name: "/usr/bin/certutil")
    fake = _FakeCertutil()
    calls = fake.calls
    monkeypatch.setattr(browser.subprocess, "run", fake.run)
    assert browser.ensure_proxy_ca_trusted() is True
    db_args = [a for argv in calls for a in argv if a.startswith("sql:")]
    assert db_args and all("browser/home/.pki/nssdb" in a for a in db_args)
    assert not any(a.endswith("/.pki/nssdb") and "browser/home" not in a for a in db_args)
    imports = [argv for argv in calls if "-A" in argv]
    assert len(imports) == 1


def test_ca_import_failure_is_reported(_home, monkeypatch, tmp_path):
    import subprocess as sp

    from agent_reach.runtime.result import ReachError

    cert, fingerprint = _self_signed(tmp_path)
    _fake_config(monkeypatch, "http://127.0.0.1:7890")
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    monkeypatch.setenv("AGENT_REACH_PROXY_CA_SHA256", fingerprint)
    monkeypatch.setattr(browser.shutil, "which", lambda name: "/usr/bin/certutil")
    monkeypatch.setattr(browser.subprocess, "run",
                        lambda argv, **k: sp.CompletedProcess(argv, 1, stdout="", stderr="boom"))
    with pytest.raises(ReachError):
        browser.ensure_proxy_ca_trusted()


def test_normalize_ca_fingerprint():
    assert browser.normalize_ca_fingerprint(None) is None
    assert browser.normalize_ca_fingerprint("none") is None
    assert browser.normalize_ca_fingerprint("AB:" * 31 + "AB") == "ab" * 32
    with pytest.raises(ValueError):
        browser.normalize_ca_fingerprint("xyz")


def _relay_upstream(received):
    import socket
    import threading

    def upstream():
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        received["port"] = server.getsockname()[1]
        server.settimeout(10)
        try:
            while True:
                conn, _ = server.accept()
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                received.setdefault("heads", []).append(data)
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                conn.close()
        except OSError:
            pass
        finally:
            server.close()

    threading.Thread(target=upstream, daemon=True).start()
    while "port" not in received:
        pass
    return received["port"]


def test_relay_rejects_non_connect_and_bad_port(monkeypatch):
    import socket

    from agent_reach.runtime import browser_watcher

    received = {}
    port = _relay_upstream(received)
    monkeypatch.setenv("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL", f"127.0.0.1:{port}")
    relay = browser_watcher._start_proxy_relay(f"http://user:secret@127.0.0.1:{port}")
    with socket.create_connection(("127.0.0.1", relay), timeout=5) as client:
        client.sendall(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        assert b"405" in client.recv(4096)
    with socket.create_connection(("127.0.0.1", relay), timeout=5) as client:
        client.sendall(b"CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n")
        assert b"403" in client.recv(4096)
    assert "heads" not in received  # nothing reached upstream, no auth sent


def test_relay_refuses_public_cleartext_and_socks_auth(monkeypatch):
    from agent_reach.runtime import browser_watcher

    monkeypatch.setattr(browser_watcher, "_resolve_upstream",
                        lambda host, port: ["93.184.216.34"])
    with pytest.raises(browser_watcher.ProxyRelayError) as excinfo:
        browser_watcher._start_proxy_relay("http://user:secret@proxy.example.com:8080")
    assert "secret" not in str(excinfo.value)
    with pytest.raises(browser_watcher.ProxyRelayError):
        browser_watcher._start_proxy_relay("socks5://user:secret@127.0.0.1:1080")


def test_relay_connection_cap(monkeypatch):
    import socket
    import time

    from agent_reach.runtime import browser_watcher

    received = {}
    port = _relay_upstream(received)
    monkeypatch.setenv("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL", f"127.0.0.1:{port}")
    monkeypatch.setattr(browser_watcher, "_RELAY_MAX_CONNECTIONS", 1)
    relay = browser_watcher._start_proxy_relay(f"http://user:secret@127.0.0.1:{port}")
    first = socket.create_connection(("127.0.0.1", relay), timeout=5)
    try:
        time.sleep(0.3)  # first connection holds the only slot (handshake pending)
        with socket.create_connection(("127.0.0.1", relay), timeout=5) as second:
            second.settimeout(5)
            assert b"503" in second.recv(4096)
    finally:
        first.close()


def test_proxy_handoff_file_consumed_and_deleted(_home, monkeypatch):
    import os
    import stat

    from agent_reach.runtime import browser_watcher

    path = browser._write_proxy_handoff("http://user:secret@127.0.0.1:7890")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    monkeypatch.setenv("REACH_BROWSER_PROXY_FILE", str(path))
    assert browser_watcher._consume_proxy_handoff() == "http://user:secret@127.0.0.1:7890"
    assert not path.exists()
    assert "REACH_BROWSER_PROXY_FILE" not in os.environ


def test_watcher_env_has_no_proxy_credentials(_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://user:secret@127.0.0.1:7890")
    env = browser._watcher_env()
    assert not any("secret" in v for v in env.values())
    assert "HTTPS_PROXY" not in env and "REACH_BROWSER_PROXY" not in env


# ── Dot AR-01 v3: CA lifecycle, plaintext opt-in, handoff failure ──

class _FakeCertutil:
    """Stateful certutil stand-in: nickname -> SHA-256 fingerprint."""

    def __init__(self, db=None, fail_delete=()):
        self.db = dict(db or {})
        self.fail_delete = set(fail_delete)
        self.calls = []

    def run(self, argv, **kwargs):
        import hashlib
        import ssl
        import subprocess as sp
        from pathlib import Path

        self.calls.append(argv)
        if "-N" in argv:
            db_dir = Path(argv[argv.index("-d") + 1][len("sql:"):])
            db_dir.mkdir(parents=True, exist_ok=True)
            (db_dir / "cert9.db").touch()
            return sp.CompletedProcess(argv, 0, stdout="")
        if "-A" in argv:
            nickname = argv[argv.index("-n") + 1]
            pem = Path(argv[argv.index("-i") + 1]).read_text()
            der = ssl.PEM_cert_to_DER_cert(pem)
            self.db[nickname] = hashlib.sha256(der).hexdigest()
            return sp.CompletedProcess(argv, 0, stdout="")
        if "-D" in argv:
            nickname = argv[argv.index("-n") + 1]
            if nickname in self.fail_delete:
                return sp.CompletedProcess(argv, 1, stdout="", stderr="boom")
            self.db.pop(nickname, None)
            return sp.CompletedProcess(argv, 0, stdout="")
        if "-L" in argv and "-n" in argv:
            nickname = argv[argv.index("-n") + 1]
            if nickname not in self.db:
                return sp.CompletedProcess(argv, 1, stdout="", stderr="not found")
            return sp.CompletedProcess(
                argv, 0, stdout=f"Fingerprint (SHA-256):\n        {self.db[nickname]}\n")
        if "-L" in argv:
            lines = "".join(f"{nick}    CT,C,C\n" for nick in self.db)
            return sp.CompletedProcess(argv, 0, stdout=lines)
        return sp.CompletedProcess(argv, 0, stdout="")


def _ca_setup(_home, monkeypatch, tmp_path, fake):
    cert, fingerprint = _self_signed(tmp_path)
    _fake_config(monkeypatch, "http://127.0.0.1:7890")
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    monkeypatch.setenv("AGENT_REACH_PROXY_CA_SHA256", fingerprint)
    monkeypatch.setattr(browser.shutil, "which", lambda name: "/usr/bin/certutil")
    monkeypatch.setattr(browser.subprocess, "run", fake.run)
    # Pretend the dedicated db already exists so -N is skipped.
    nssdb = browser._proxy_ca_nssdb()
    nssdb.mkdir(parents=True)
    (nssdb / "cert9.db").touch()
    return fingerprint


def test_ca_rotation_removes_previous_managed_ca(_home, monkeypatch, tmp_path):
    old = "reach-proxy-ca-" + "a" * 16
    fake = _FakeCertutil({old: "a" * 64, "someone-elses-ca": "b" * 64})
    fingerprint = _ca_setup(_home, monkeypatch, tmp_path, fake)
    assert browser.ensure_proxy_ca_trusted() is True
    managed = [n for n in fake.db if n.startswith("reach-proxy-ca-")]
    assert managed == ["reach-proxy-ca-" + fingerprint[:16]]
    assert fake.db["someone-elses-ca"] == "b" * 64  # unmanaged cert untouched


def test_ca_rotation_cleanup_failure_refuses_launch(_home, monkeypatch, tmp_path):
    from agent_reach.runtime.result import ReachError

    old = "reach-proxy-ca-" + "a" * 16
    fake = _FakeCertutil({old: "a" * 64}, fail_delete={old})
    _ca_setup(_home, monkeypatch, tmp_path, fake)
    with pytest.raises(ReachError, match="cleanup is incomplete"):
        browser.ensure_proxy_ca_trusted()
    assert old in fake.db  # stale trust remains, and success was not reported


def test_ca_revoke_removes_and_verifies_absent(_home, monkeypatch, tmp_path):
    fake = _FakeCertutil({"reach-proxy-ca-" + "a" * 16: "a" * 64,
                          "reach-proxy-ca-" + "b" * 16: "b" * 64,
                          "someone-elses-ca": "c" * 64})
    _ca_setup(_home, monkeypatch, tmp_path, fake)
    assert browser.remove_proxy_ca_trusted() is True
    assert list(fake.db) == ["someone-elses-ca"]
    assert browser.remove_proxy_ca_trusted() is False  # verified absent


def test_ca_revoke_failure_raises(_home, monkeypatch, tmp_path):
    from agent_reach.runtime.result import ReachError

    nick = "reach-proxy-ca-" + "a" * 16
    fake = _FakeCertutil({nick: "a" * 64}, fail_delete={nick})
    _ca_setup(_home, monkeypatch, tmp_path, fake)
    with pytest.raises(ReachError):
        browser.remove_proxy_ca_trusted()
    assert nick in fake.db


def test_ca_authorization_env_precedence_over_config(monkeypatch):
    _fake_config(monkeypatch, {"proxy_ca_sha256": "b" * 64})
    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    assert browser.proxy_ca_authorization() == ("b" * 64, "config")
    monkeypatch.setenv("AGENT_REACH_PROXY_CA_SHA256", "a" * 64)
    assert browser.proxy_ca_authorization() == ("a" * 64, "env")
    monkeypatch.setenv("AGENT_REACH_PROXY_CA_SHA256", "none")
    assert browser.proxy_ca_authorization() == (None, "env")


def test_configure_ca_clear_failure_is_not_reported_cleared(isolated_home, monkeypatch):
    from agent_reach.config import Config
    from agent_reach.runtime import manage
    from agent_reach.runtime.result import ReachError

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)

    def boom():
        raise ReachError("NEED_SETUP", "cleanup failed")

    monkeypatch.setattr(browser, "remove_proxy_ca_trusted", boom)
    with pytest.raises(ReachError, match="cleanup failed"):
        manage.configure("proxy-ca-sha256", "none")
    assert Config(read_only=True).get("proxy_ca_sha256") == "a" * 64


def test_configure_ca_clear_warns_about_env_override(isolated_home, monkeypatch):
    from agent_reach.config import Config
    from agent_reach.runtime import manage

    # Env authorization still effective: clearing the config must not
    # terminate the session, strip the NSS database, or claim revocation.
    monkeypatch.setattr(browser, "remove_proxy_ca_trusted",
                        lambda: (_ for _ in ()).throw(AssertionError("NSS touched")))
    monkeypatch.setattr(browser, "terminate_running_session",
                        lambda: (_ for _ in ()).throw(AssertionError("session touched")))
    monkeypatch.setenv("AGENT_REACH_PROXY_CA_SHA256", "c" * 64)
    result = manage.configure("proxy-ca-sha256", "none")
    assert result["cleared"] is True
    assert result["revoked_effective"] is False
    assert result["effective_changed"] is False
    assert result["session_terminated"] is False
    assert "ca_verified_absent" not in result
    assert result["env_override"] is True
    assert "AGENT_REACH_PROXY_CA_SHA256" in result["warning"]
    assert "NOT" in result["warning"] and "revoked" in result["warning"]
    assert Config(read_only=True).get("proxy_ca_sha256") is None


def test_configure_ca_legacy_home_hint_not_auto_cleared(isolated_home, monkeypatch):
    from agent_reach.runtime import manage

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    legacy = isolated_home / ".pki" / "nssdb"
    legacy.mkdir(parents=True)
    (legacy / "cert9.db").touch()
    result = manage.configure("proxy-ca-sha256", "a" * 64)
    assert "legacy_ca_migration" in result
    assert "does not" in result["legacy_ca_migration"]
    assert (legacy / "cert9.db").exists()  # hint only, never auto-cleared


def test_plaintext_endpoint_normalization():
    assert browser.normalize_plaintext_local_endpoints(None) == ()
    assert browser.normalize_plaintext_local_endpoints("none") == ()
    assert browser.normalize_plaintext_local_endpoints(
        "Proxy.Local:8080, [::1]:3128") == (("proxy.local", 8080), ("::1", 3128))
    for bad in ("http://127.0.0.1:8080", "user@127.0.0.1:8080", "127.0.0.1",
                "127.0.0.1:99999", "127.0.0.1:8080/path"):
        with pytest.raises(ValueError):
            browser.normalize_plaintext_local_endpoints(bad)


def test_configure_plaintext_local_save_clear_and_env_precedence(isolated_home, monkeypatch):
    from agent_reach.config import Config
    from agent_reach.runtime import manage
    from agent_reach.runtime.result import ReachError

    monkeypatch.delenv("AGENT_REACH_PROXY_ALLOW_PLAINTEXT_LOCAL", raising=False)
    result = manage.configure("proxy-allow-plaintext-local", "127.0.0.1:7890")
    assert result["effective_source"] == "config"
    assert Config(read_only=True).get("proxy_allow_plaintext_local") == "127.0.0.1:7890"
    assert browser.proxy_plaintext_local_authorization() == ((("127.0.0.1", 7890),), "config")
    monkeypatch.setenv("AGENT_REACH_PROXY_ALLOW_PLAINTEXT_LOCAL", "10.0.0.2:3128")
    assert browser.proxy_plaintext_local_authorization() == ((("10.0.0.2", 3128),), "env")
    result = manage.configure("proxy-allow-plaintext-local", "none")
    assert result["cleared"] is True and result["env_override"] is True
    with pytest.raises(ReachError):
        manage.configure("proxy-allow-plaintext-local", "http://127.0.0.1:7890")


def test_relay_plaintext_unapproved_local_endpoint_refused(monkeypatch):
    from agent_reach.runtime import browser_watcher

    monkeypatch.delenv("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL", raising=False)
    monkeypatch.delenv("AGENT_REACH_PROXY_ALLOW_PLAINTEXT_LOCAL", raising=False)
    _fake_config(monkeypatch, None)
    received = {}
    port = _relay_upstream(received)
    with pytest.raises(browser_watcher.ProxyRelayError) as excinfo:
        browser_watcher._start_proxy_relay(f"http://user:secret@127.0.0.1:{port}")
    assert "secret" not in str(excinfo.value)
    assert "heads" not in received
    # Approved for a different port does not approve this endpoint.
    monkeypatch.setenv("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL", f"127.0.0.1:{port + 1}")
    with pytest.raises(browser_watcher.ProxyRelayError):
        browser_watcher._start_proxy_relay(f"http://user:secret@127.0.0.1:{port}")


def test_relay_plaintext_approved_public_endpoint_still_refused(monkeypatch):
    from agent_reach.runtime import browser_watcher

    monkeypatch.setattr(browser_watcher, "_resolve_upstream",
                        lambda host, port: ["93.184.216.34"])
    monkeypatch.setenv("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL", "proxy.example.com:8080")
    with pytest.raises(browser_watcher.ProxyRelayError):
        browser_watcher._start_proxy_relay("http://user:secret@proxy.example.com:8080")


def test_upstream_https_tls_verification_failure_refused(monkeypatch):
    import socket
    import threading

    from agent_reach.runtime import browser_watcher

    received = {}

    def plain_server():
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        received["port"] = server.getsockname()[1]
        conn, _ = server.accept()
        conn.settimeout(5)
        try:
            received["data"] = conn.recv(4096)
        except OSError:
            received["data"] = b""
        conn.close()
        server.close()

    threading.Thread(target=plain_server, daemon=True).start()
    while "port" not in received:
        pass
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    with pytest.raises(browser_watcher.ProxyRelayError, match="could not be verified"):
        browser_watcher._connect_upstream("https", "127.0.0.1", received["port"])
    assert b"secret" not in received.get("data", b"")
    assert b"Basic" not in received.get("data", b"")


def test_upstream_https_verified_tls_relays_auth(monkeypatch, tmp_path):
    import base64
    import shutil
    import socket
    import ssl
    import subprocess
    import threading

    from agent_reach.runtime import browser_watcher

    if not shutil.which("openssl"):
        pytest.skip("openssl unavailable")
    cert, key = tmp_path / "proxy.pem", tmp_path / "proxy.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                   capture_output=True, check=True)
    received = {}

    def tls_upstream():
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        received["port"] = server.getsockname()[1]
        conn, _ = server.accept()
        with context.wrap_socket(conn, server_side=True) as tls:
            data = b""
            while b"\r\n\r\n" not in data:
                data += tls.recv(4096)
            received["head"] = data
            tls.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        server.close()

    threading.Thread(target=tls_upstream, daemon=True).start()
    while "port" not in received:
        pass
    monkeypatch.setenv("SSL_CERT_FILE", str(cert))
    monkeypatch.delenv("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL", raising=False)
    relay = browser_watcher._start_proxy_relay(
        f"https://user:secret@127.0.0.1:{received['port']}")
    with socket.create_connection(("127.0.0.1", relay), timeout=5) as client:
        client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        assert b"200 Connection Established" in client.recv(4096)
    expected = base64.b64encode(b"user:secret")
    assert b"Proxy-Authorization: Basic " + expected in received["head"]


def test_handoff_failure_is_startup_failure_not_direct(_home, monkeypatch, tmp_path):
    from agent_reach.runtime import browser_watcher

    missing = tmp_path / "nope"
    monkeypatch.setenv("REACH_BROWSER_PROXY_FILE", str(missing))
    with pytest.raises(browser_watcher.ProxyRelayError, match="refusing to launch"):
        browser_watcher.watch(launch="about:blank", cloak=True)

    empty = tmp_path / "empty"
    empty.write_text("  \n")
    monkeypatch.setenv("REACH_BROWSER_PROXY_FILE", str(empty))
    with pytest.raises(browser_watcher.ProxyRelayError, match="empty"):
        browser_watcher._consume_proxy_handoff()
    assert not empty.exists()  # cleaned up even on failure

    monkeypatch.delenv("REACH_BROWSER_PROXY_FILE", raising=False)
    monkeypatch.setenv("REACH_BROWSER_PROXY", "")
    with pytest.raises(browser_watcher.ProxyRelayError, match="empty"):
        browser_watcher._consume_proxy_handoff()


def _launch_monkeypatch(monkeypatch):
    monkeypatch.setattr(browser, "is_running", lambda: False)
    monkeypatch.setattr(browser, "ensure_chrome", lambda: "/chrome")
    monkeypatch.setattr(browser, "ensure_proxy_ca_trusted", lambda: False)
    monkeypatch.setattr(browser, "_prepare_shared_profile", lambda: None)
    monkeypatch.setattr(browser, "can_load_extension", lambda: True)
    monkeypatch.setattr(browser, "extension_version", lambda: "1.0")
    monkeypatch.setattr(browser, "browser_proxy",
                        lambda: "http://user:secret@127.0.0.1:7890")


def test_launch_spawn_failure_cleans_handoff(_home, monkeypatch):
    from agent_reach.runtime.result import ReachError

    _launch_monkeypatch(monkeypatch)
    captured = {}

    def boom(argv, **kwargs):
        captured["handoff"] = kwargs["env"]["REACH_BROWSER_PROXY_FILE"]
        raise OSError("no such python")

    monkeypatch.setattr(browser.subprocess, "Popen", boom)
    with pytest.raises(ReachError, match="could not start"):
        browser._launch("about:blank")
    from pathlib import Path
    assert not Path(captured["handoff"]).exists()


def test_launch_watcher_exit_cleans_handoff(_home, monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace

    from agent_reach.runtime.result import ReachError

    _launch_monkeypatch(monkeypatch)
    captured = {}

    def fake_popen(argv, **kwargs):
        captured["handoff"] = kwargs["env"]["REACH_BROWSER_PROXY_FILE"]
        return SimpleNamespace(poll=lambda: 1)

    monkeypatch.setattr(browser.subprocess, "Popen", fake_popen)
    with pytest.raises(ReachError, match="did not open"):
        browser._launch("about:blank")
    assert not Path(captured["handoff"]).exists()


def test_windows_fallback_refuses_authenticated_proxy(_home, monkeypatch):
    from agent_reach.runtime.result import ReachError

    _launch_monkeypatch(monkeypatch)
    monkeypatch.setattr(browser, "can_load_extension", lambda: False)
    monkeypatch.setattr(browser.subprocess, "Popen",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("launched")))
    with pytest.raises(ReachError, match="authenticated proxies are not supported"):
        browser._launch("about:blank")


def test_pipe_chrome_proxy_goes_through_relay(monkeypatch):
    from agent_reach.runtime import browser_watcher

    received = {}
    port = _relay_upstream(received)
    monkeypatch.setenv("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL", f"127.0.0.1:{port}")
    server = browser_watcher._proxy_server_for(f"http://user:secret@127.0.0.1:{port}")
    assert server.startswith("http://127.0.0.1:") and str(port) not in server
    argv = browser.chrome_argv("/chrome", "about:blank", pipe=True, proxy_server=server)
    assert f"--proxy-server={server}" in argv
    assert not any("secret" in a for a in argv)
    # Unapproved cleartext is refused before Chrome would start.
    monkeypatch.delenv("REACH_BROWSER_PROXY_PLAINTEXT_LOCAL", raising=False)
    _fake_config(monkeypatch, None)
    with pytest.raises(browser_watcher.ProxyRelayError):
        browser_watcher._launch_with_pipe(
            "/chrome", "about:blank", proxy=f"http://user:secret@127.0.0.1:{port}")


def test_watcher_env_carries_plaintext_approval_without_credentials(_home, monkeypatch):
    _fake_config(monkeypatch, {"proxy_allow_plaintext_local": "127.0.0.1:7890"})
    monkeypatch.delenv("AGENT_REACH_PROXY_ALLOW_PLAINTEXT_LOCAL", raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://user:secret@127.0.0.1:7890")
    env = browser._watcher_env()
    assert env["REACH_BROWSER_PROXY_PLAINTEXT_LOCAL"] == "127.0.0.1:7890"
    assert not any("secret" in v for v in env.values())


# ── Dot AR-01 v4: live-session revocation, handoff deletion failure ──

def test_configure_ca_revoke_terminates_running_session(isolated_home, monkeypatch):
    from agent_reach.config import Config
    from agent_reach.runtime import manage

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)
    generation_before = browser.ca_config_generation()
    calls = []
    monkeypatch.setattr(browser, "terminate_running_session",
                        lambda: calls.append("terminate") or True)
    monkeypatch.setattr(browser, "remove_proxy_ca_trusted",
                        lambda: calls.append("remove") or True)
    monkeypatch.setattr(browser, "is_running", lambda: False)
    monkeypatch.setattr(browser, "watcher_running", lambda: False)
    result = manage.configure("proxy-ca-sha256", "none")
    # Session terminated before NSS cleanup, both before success is reported.
    assert calls == ["terminate", "remove"]
    assert result["cleared"] is True and result["revoked_effective"] is True
    assert result["session_terminated"] is True
    assert result["no_running_session"] is True
    assert result["ca_verified_absent"] is True
    assert Config(read_only=True).get("proxy_ca_sha256") is None
    assert browser.ca_config_generation() == generation_before + 1


def test_configure_ca_rotation_terminates_and_clears_old(isolated_home, monkeypatch):
    from agent_reach.config import Config
    from agent_reach.runtime import manage

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)
    monkeypatch.setattr(browser, "terminate_running_session", lambda: True)
    monkeypatch.setattr(browser, "remove_proxy_ca_trusted", lambda: True)
    monkeypatch.setattr(browser, "is_running", lambda: False)
    monkeypatch.setattr(browser, "watcher_running", lambda: False)
    result = manage.configure("proxy-ca-sha256", "b" * 64)
    assert result["effective_changed"] is True
    assert result["session_terminated"] is True
    assert result["ca_verified_absent"] is True
    assert Config(read_only=True).get("proxy_ca_sha256") == "b" * 64
    # Re-setting the same fingerprint is not a rotation: no termination.
    monkeypatch.setattr(browser, "terminate_running_session",
                        lambda: (_ for _ in ()).throw(AssertionError("terminated")))
    result = manage.configure("proxy-ca-sha256", "b" * 64)
    assert result["effective_changed"] is False


def test_configure_ca_revoke_termination_failure_not_reported(isolated_home, monkeypatch):
    from agent_reach.config import Config
    from agent_reach.runtime import manage
    from agent_reach.runtime.result import ReachError

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)
    generation_before = browser.ca_config_generation()

    def boom():
        raise ReachError("UPSTREAM_BROKEN", "session could not be verified stopped")

    monkeypatch.setattr(browser, "terminate_running_session", boom)
    monkeypatch.setattr(browser, "remove_proxy_ca_trusted",
                        lambda: (_ for _ in ()).throw(AssertionError("NSS touched")))
    with pytest.raises(ReachError, match="verified stopped"):
        manage.configure("proxy-ca-sha256", "none")
    # Nothing claimed or changed: saved opt-in and generation untouched.
    assert Config(read_only=True).get("proxy_ca_sha256") == "a" * 64
    assert browser.ca_config_generation() == generation_before


def test_terminate_running_session_verifies_gone(_home, monkeypatch):
    from agent_reach.runtime.result import ReachError

    state = {"running": True, "watcher": True}
    monkeypatch.setattr(browser, "is_running", lambda: state["running"])
    monkeypatch.setattr(browser, "watcher_running", lambda: state["watcher"])
    monkeypatch.setattr(browser, "_close_for_restart",
                        lambda: state.update(running=False, watcher=False))
    assert browser.terminate_running_session() is True
    assert browser.terminate_running_session() is False  # nothing running
    # Watcher alive without a browser and not exiting: explicit failure.
    state.update(running=False, watcher=True)
    monkeypatch.setattr(browser, "wait_for", lambda *a, **k: False)
    with pytest.raises(ReachError, match="watcher is still running"):
        browser.terminate_running_session()


def test_session_ca_stale_generation_and_legacy(_home, monkeypatch):
    _fake_config(monkeypatch, {"proxy_ca_sha256": "a" * 64})
    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    assert browser.session_ca_stale() is True  # no launch record (legacy)
    browser.update_state(ca_session_fingerprint="a" * 64,
                         ca_session_generation=browser.ca_config_generation())
    assert browser.session_ca_stale() is False
    browser.bump_ca_config_generation()  # revocation/rotation happened
    assert browser.session_ca_stale() is True
    browser.update_state(ca_session_fingerprint="b" * 64,
                         ca_session_generation=browser.ca_config_generation())
    assert browser.session_ca_stale() is True  # fingerprint rotated


def test_ensure_running_never_reuses_pre_revocation_session(_home, monkeypatch):
    _fake_config(monkeypatch, {})  # authorization revoked: no fingerprint
    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    browser.update_state(ca_session_fingerprint="a" * 64,
                         ca_session_generation=0)
    browser.bump_ca_config_generation()
    state = {"running": True}
    calls = []
    monkeypatch.setattr(browser, "is_running", lambda: state["running"])
    monkeypatch.setattr(browser, "watcher_running", lambda: False)
    monkeypatch.setattr(browser, "_require_owned", lambda: None)
    monkeypatch.setattr(browser, "bound_context", lambda: "ctx")
    monkeypatch.setattr(browser, "dedicated_context", lambda: "ctx")
    monkeypatch.setattr(browser, "connected_contexts",
                        lambda: ["ctx"] if state["running"] else [])
    monkeypatch.setattr(browser, "can_load_extension", lambda: True)

    def close():
        calls.append("close")
        state["running"] = False

    def launch(url, headless=True):
        calls.append("launch")
        state["running"] = True
        browser.update_state(ca_session_fingerprint="",
                             ca_session_generation=browser.ca_config_generation())

    monkeypatch.setattr(browser, "_close_for_restart", close)
    monkeypatch.setattr(browser, "_launch", launch)
    browser.ensure_running()
    assert calls == ["close", "launch"]  # old instance closed, not reused
    # A fresh session under the current authorization is reused as before.
    calls.clear()
    browser.ensure_running()
    assert calls == []


def test_ensure_proxy_ca_trusted_revoked_cleans_nss(_home, monkeypatch):
    fake = _FakeCertutil({"reach-proxy-ca-" + "a" * 16: "a" * 64,
                          "someone-elses-ca": "b" * 64})
    _fake_config(monkeypatch, "http://127.0.0.1:7890")
    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    monkeypatch.setattr(browser.shutil, "which", lambda name: "/usr/bin/certutil")
    monkeypatch.setattr(browser.subprocess, "run", fake.run)
    nssdb = browser._proxy_ca_nssdb()
    nssdb.mkdir(parents=True)
    (nssdb / "cert9.db").touch()
    assert browser.ensure_proxy_ca_trusted() is False
    assert list(fake.db) == ["someone-elses-ca"]  # managed CA verified gone


def test_handoff_delete_failure_warns_without_secret_and_refuses(_home, monkeypatch, capsys):
    from agent_reach.runtime import browser_watcher

    path = browser._write_proxy_handoff("http://user:secret@127.0.0.1:7890")
    monkeypatch.setenv("REACH_BROWSER_PROXY_FILE", str(path))
    with monkeypatch.context() as m:
        m.setattr(browser_watcher.os, "unlink",
                  lambda p: (_ for _ in ()).throw(PermissionError("denied")))
        with pytest.raises(browser_watcher.ProxyRelayError, match="could not be deleted"):
            browser_watcher._consume_proxy_handoff()
    err = capsys.readouterr().err
    assert "could not delete proxy credential handoff" in err
    assert str(path) in err and "secret" not in err
    assert path.exists()  # leftover is named, not silently dropped
    path.unlink()


def test_stale_handoff_recycled_and_undeletable_blocks_launch(_home, monkeypatch, capsys):
    from agent_reach.runtime.result import ReachError

    root = browser.browser_root()
    root.mkdir(parents=True)
    stale = root / ".proxy-handoff-stale"
    stale.write_text("http://user:secret@127.0.0.1:7890")
    browser._cleanup_stale_handoffs()
    assert not stale.exists()
    # Undeletable leftover: warning without the credential, launch refused.
    stale.write_text("http://user:secret@127.0.0.1:7890")
    with monkeypatch.context() as m:
        m.setattr(browser.Path, "unlink",
                  lambda self, missing_ok=False: (_ for _ in ()).throw(
                      PermissionError("denied")))
        assert browser._remove_handoff(stale) is False
        with pytest.raises(ReachError, match="stale proxy credential handoff"):
            browser._cleanup_stale_handoffs()
    err = capsys.readouterr().err
    assert "could not delete proxy credential handoff" in err
    assert "secret" not in err
    stale.unlink()


# ── Dot AR-01 v5: serialized CA configure, persistence failure semantics ──

def _mock_session_cleanup(monkeypatch, calls):
    monkeypatch.setattr(browser, "terminate_running_session",
                        lambda: calls.append("terminate") or True)
    monkeypatch.setattr(browser, "remove_proxy_ca_trusted",
                        lambda: calls.append("remove") or True)
    monkeypatch.setattr(browser, "is_running", lambda: False)
    monkeypatch.setattr(browser, "watcher_running", lambda: False)


def test_configure_ca_concurrent_calls_serialized_no_shortcut_bypass(
        isolated_home, monkeypatch):
    # Thread 1 revokes (slow termination); thread 2 re-sets the fingerprint
    # that was effective before thread 1 started. Serialized under
    # start_lock, thread 2 must re-read after thread 1 commits, see no
    # effective fingerprint, and take the full effective-change path —
    # never the same-fingerprint shortcut judged on the stale snapshot,
    # which would have skipped termination/cleanup and lost the update.
    import threading
    import time

    from agent_reach.config import Config
    from agent_reach.runtime import manage

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)
    generation_before = browser.ca_config_generation()
    calls = []

    def slow_terminate():
        calls.append("terminate")
        time.sleep(0.4)
        return True

    monkeypatch.setattr(browser, "terminate_running_session", slow_terminate)
    monkeypatch.setattr(browser, "remove_proxy_ca_trusted",
                        lambda: calls.append("remove") or True)
    monkeypatch.setattr(browser, "is_running", lambda: False)
    monkeypatch.setattr(browser, "watcher_running", lambda: False)
    results, errors = {}, {}

    def run(name, value):
        try:
            results[name] = manage.configure("proxy-ca-sha256", value)
        except Exception as exc:  # surfaced by assertions below
            errors[name] = exc

    first = threading.Thread(target=run, args=("revoke", "none"))
    second = threading.Thread(target=run, args=("reset", "a" * 64))
    first.start()
    time.sleep(0.1)  # first call holds the lock, mid-termination
    second.start()
    first.join(timeout=10)
    second.join(timeout=10)
    assert not errors
    assert results["revoke"]["revoked_effective"] is True
    assert results["reset"]["effective_changed"] is True  # not the shortcut
    assert results["reset"]["session_terminated"] is True
    assert calls == ["terminate", "remove", "terminate", "remove"]
    assert Config(read_only=True).get("proxy_ca_sha256") == "a" * 64
    assert browser.ca_config_generation() == generation_before + 2


def test_configure_ca_rereads_authorization_after_lock(isolated_home, monkeypatch):
    # While another holder owns start_lock, configure must not decide from
    # a pre-lock snapshot: the config changes under it, and the shortcut
    # judgement must use the post-lock re-read.
    import threading
    import time

    from agent_reach.config import Config
    from agent_reach.runtime import manage

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)
    calls = []
    _mock_session_cleanup(monkeypatch, calls)
    results = {}
    with browser.start_lock():
        thread = threading.Thread(
            target=lambda: results.update(
                manage.configure("proxy-ca-sha256", "b" * 64)))
        thread.start()
        time.sleep(0.5)
        assert thread.is_alive()  # blocked on the lock, nothing decided yet
        assert Config(read_only=True).get("proxy_ca_sha256") == "a" * 64
        # Simulate a completed concurrent configure: config committed and
        # the generation advanced for the new fingerprint. (A bare config
        # write without the generation record is the pending state and
        # must converge instead of shortcutting; see the v6 tests.)
        Config().set("proxy_ca_sha256", "b" * 64)
        browser.bump_ca_config_generation("b" * 64)
    thread.join(timeout=10)
    # Re-read under the lock saw "b" already effective: genuine shortcut.
    assert results["effective_changed"] is False
    assert calls == []


def test_configure_ca_env_only_path_also_serialized(isolated_home, monkeypatch):
    # The env config-only branch takes the same lock: it must not write
    # the config while another configure/launch holds start_lock.
    import threading
    import time

    from agent_reach.config import Config
    from agent_reach.runtime import manage

    monkeypatch.setenv("AGENT_REACH_PROXY_CA_SHA256", "c" * 64)
    Config().set("proxy_ca_sha256", "a" * 64)
    calls = []
    _mock_session_cleanup(monkeypatch, calls)
    results = {}
    with browser.start_lock():
        thread = threading.Thread(
            target=lambda: results.update(
                manage.configure("proxy-ca-sha256", "none")))
        thread.start()
        time.sleep(0.5)
        assert thread.is_alive()
        assert Config(read_only=True).get("proxy_ca_sha256") == "a" * 64
    thread.join(timeout=10)
    assert results["env_override"] is True
    assert results["revoked_effective"] is False
    assert Config(read_only=True).get("proxy_ca_sha256") is None
    assert calls == []  # env authorization untouched, as reported


def test_configure_ca_persistence_failure_semantics(isolated_home, monkeypatch):
    # Persisting fails after termination/NSS cleanup: the error must say
    # the config was not committed but the session was already stopped,
    # and the generation must not have advanced (persist-before-bump).
    from agent_reach.config import Config
    from agent_reach.runtime import manage
    from agent_reach.runtime.result import ReachError

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)
    generation_before = browser.ca_config_generation()
    calls = []
    _mock_session_cleanup(monkeypatch, calls)
    monkeypatch.setattr(
        Config, "delete",
        lambda self, key: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(ReachError, match="NOT committed") as caught:
        manage.configure("proxy-ca-sha256", "none")
    message = str(caught.value)
    assert "already stopped" in message
    assert "generation are unchanged" in message
    assert calls == ["terminate", "remove"]  # side effects happened, named
    assert Config(read_only=True).get("proxy_ca_sha256") == "a" * 64
    assert browser.ca_config_generation() == generation_before


def test_configure_ca_generation_bump_failure_semantics(isolated_home, monkeypatch):
    # Bump fails after persisting: config committed, cleanup done, but
    # the generation did not advance — the error must say exactly that.
    from agent_reach.config import Config
    from agent_reach.runtime import manage
    from agent_reach.runtime.result import ReachError

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)
    generation_before = browser.ca_config_generation()
    calls = []
    _mock_session_cleanup(monkeypatch, calls)
    monkeypatch.setattr(
        browser, "bump_ca_config_generation",
        lambda: (_ for _ in ()).throw(OSError("state write failed")))
    with pytest.raises(ReachError, match="config was committed") as caught:
        manage.configure("proxy-ca-sha256", "none")
    assert "generation could not be advanced" in str(caught.value)
    assert calls == ["terminate", "remove"]
    assert Config(read_only=True).get("proxy_ca_sha256") is None
    assert browser.ca_config_generation() == generation_before


def test_spawn_failure_error_names_undeletable_handoff(_home, monkeypatch, capsys):
    # Parent spawn failure + handoff deletion failure: the exception text
    # itself (not only stderr) must carry the manual-cleanup hint, and
    # neither may contain the credential value.
    from pathlib import Path

    from agent_reach.runtime.result import ReachError

    browser.browser_root().mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(browser, "is_running", lambda: False)
    monkeypatch.setattr(browser, "ensure_chrome", lambda: "/chrome")
    monkeypatch.setattr(browser, "ensure_proxy_ca_trusted", lambda: False)
    monkeypatch.setattr(browser, "_prepare_shared_profile", lambda: None)
    monkeypatch.setattr(browser, "can_load_extension", lambda: True)
    monkeypatch.setattr(browser, "extension_version", lambda: "1")
    monkeypatch.setattr(browser, "browser_proxy",
                        lambda: "http://user:secret@127.0.0.1:7890")
    monkeypatch.setattr(browser, "_watcher_env", lambda: {})
    monkeypatch.setattr(
        browser.subprocess, "Popen",
        lambda *a, **k: (_ for _ in ()).throw(OSError("spawn denied")))
    real_unlink = Path.unlink

    def guarded_unlink(self, missing_ok=False):
        if ".proxy-handoff-" in self.name:
            raise PermissionError("denied")
        return real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", guarded_unlink)
    with pytest.raises(ReachError, match="could not start") as caught:
        browser._launch("about:blank")
    message = str(caught.value)
    assert "must be removed manually" in message
    assert "secret" not in message
    err = capsys.readouterr().err
    assert "could not delete proxy credential handoff" in err
    assert "secret" not in err
    leftovers = list(browser.browser_root().glob(".proxy-handoff-*"))
    assert len(leftovers) == 1
    real_unlink(leftovers[0])


# ── Dot AR-01 v6: config transaction lock, committed semantics, pending
# generation convergence ──

def test_configure_ca_chmod_failure_after_replace_reports_committed(
        isolated_home, monkeypatch):
    # The atomic replace succeeds but post-replace permission tightening
    # fails: the error must report the config as committed (never "NOT
    # committed"), the revocation must be on disk, and the generation
    # must still advance so the state converges in the same call.
    import os
    import sys

    from agent_reach.config import Config
    from agent_reach.runtime import manage
    from agent_reach.runtime.result import ReachError

    if sys.platform == "win32":
        pytest.skip("post-replace chmod is POSIX-only")
    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)
    generation_before = browser.ca_config_generation()
    calls = []
    _mock_session_cleanup(monkeypatch, calls)
    monkeypatch.setattr(
        os, "chmod",
        lambda *a, **k: (_ for _ in ()).throw(PermissionError("chmod denied")))
    with pytest.raises(ReachError) as caught:
        manage.configure("proxy-ca-sha256", "none")
    message = str(caught.value)
    assert "config was committed" in message
    assert "NOT committed" not in message
    assert "permissions" in message
    assert calls == ["terminate", "remove"]
    assert Config(read_only=True).get("proxy_ca_sha256") is None
    assert browser.ca_config_generation() == generation_before + 1
    assert browser.ca_generation_pending(None) is False


def test_configure_ca_generation_failure_retry_same_fingerprint_converges(
        isolated_home, monkeypatch):
    # Config committed but the generation bump fails; retrying the same
    # fingerprint must detect the pending generation and converge it
    # (full terminate/remove/bump path), not take the same-fingerprint
    # shortcut and leave the generation stale forever.
    from agent_reach.config import Config
    from agent_reach.runtime import manage
    from agent_reach.runtime.result import ReachError

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)
    generation_before = browser.ca_config_generation()
    calls = []
    _mock_session_cleanup(monkeypatch, calls)
    real_bump = browser.bump_ca_config_generation
    bump_attempts = []

    def flaky_bump(fingerprint=None):
        bump_attempts.append(fingerprint)
        if len(bump_attempts) == 1:
            raise OSError("state write failed")
        return real_bump(fingerprint)

    monkeypatch.setattr(browser, "bump_ca_config_generation", flaky_bump)
    with pytest.raises(ReachError, match="config was committed"):
        manage.configure("proxy-ca-sha256", "b" * 64)
    assert Config(read_only=True).get("proxy_ca_sha256") == "b" * 64
    assert browser.ca_config_generation() == generation_before
    assert browser.ca_generation_pending("b" * 64) is True
    assert calls == ["terminate", "remove"]

    result = manage.configure("proxy-ca-sha256", "b" * 64)  # retry
    assert result["config_committed"] is True
    assert result["generation_converged"] is True
    assert result["effective_changed"] is False  # value already effective
    assert result["session_terminated"] is True
    assert calls == ["terminate", "remove", "terminate", "remove"]
    assert browser.ca_config_generation() == generation_before + 1
    assert browser.ca_generation_pending("b" * 64) is False
    assert Config(read_only=True).get("proxy_ca_sha256") == "b" * 64

    # Once converged, the same fingerprint is a genuine shortcut again:
    # no termination, no further generation advance.
    monkeypatch.setattr(
        browser, "terminate_running_session",
        lambda: (_ for _ in ()).throw(AssertionError("terminated")))
    result = manage.configure("proxy-ca-sha256", "b" * 64)
    assert result["effective_changed"] is False
    assert "generation_converged" not in result
    assert browser.ca_config_generation() == generation_before + 1


def test_configure_ordinary_key_concurrent_with_ca_revoke_no_lost_update(
        isolated_home, monkeypatch):
    # An ordinary configure (config transaction lock only) commits while
    # a CA revocation (start_lock -> config transaction lock) is still
    # terminating the session; the revocation's persist must merge its
    # key deletion into the fresh file, keeping the ordinary key, and
    # the ordinary write must not resurrect the revoked fingerprint.
    import threading
    import time

    from agent_reach.config import Config
    from agent_reach.runtime import manage

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    manage.configure("proxy-ca-sha256", "a" * 64)
    generation_before = browser.ca_config_generation()
    calls = []

    def slow_terminate():
        calls.append("terminate")
        time.sleep(0.4)
        return True

    monkeypatch.setattr(browser, "terminate_running_session", slow_terminate)
    monkeypatch.setattr(browser, "remove_proxy_ca_trusted",
                        lambda: calls.append("remove") or True)
    monkeypatch.setattr(browser, "is_running", lambda: False)
    monkeypatch.setattr(browser, "watcher_running", lambda: False)
    results, errors = {}, {}

    def run(name, key, value):
        try:
            results[name] = manage.configure(key, value)
        except Exception as exc:  # surfaced by assertions below
            errors[name] = exc

    revoke = threading.Thread(
        target=run, args=("revoke", "proxy-ca-sha256", "none"))
    ordinary = threading.Thread(
        target=run, args=("ordinary", "groq-key", "gsk_test"))
    revoke.start()
    time.sleep(0.1)  # revocation holds start_lock, mid-termination
    ordinary.start()
    revoke.join(timeout=10)
    ordinary.join(timeout=10)
    assert not errors
    assert results["revoke"]["revoked_effective"] is True
    assert results["ordinary"]["saved"] is True
    reloaded = Config(read_only=True)
    assert reloaded.get("proxy_ca_sha256") is None  # revocation kept
    assert reloaded.get("groq_api_key") == "gsk_test"  # ordinary kept
    assert browser.ca_config_generation() == generation_before + 1


def test_ordinary_configure_does_not_take_start_lock(isolated_home, monkeypatch):
    # Lock ordering start_lock -> config transaction lock, never the
    # reverse: while start_lock is held (a CA configure / launch in
    # progress), an ordinary configure still completes because it takes
    # only the config transaction lock; a CA configure waits.
    import threading
    import time

    from agent_reach.config import Config
    from agent_reach.runtime import manage

    monkeypatch.delenv("AGENT_REACH_PROXY_CA_SHA256", raising=False)
    calls = []
    _mock_session_cleanup(monkeypatch, calls)
    results = {}
    with browser.start_lock():
        ordinary = threading.Thread(
            target=lambda: results.update(
                ordinary=manage.configure("groq-key", "gsk_test")))
        ordinary.start()
        ordinary.join(timeout=10)
        assert not ordinary.is_alive()  # completed under held start_lock
        assert Config(read_only=True).get("groq_api_key") == "gsk_test"
        ca = threading.Thread(
            target=lambda: results.update(
                ca=manage.configure("proxy-ca-sha256", "a" * 64)))
        ca.start()
        time.sleep(0.5)
        assert ca.is_alive()  # CA configure waits for start_lock
    ca.join(timeout=10)
    assert results["ca"]["config_committed"] is True
    assert Config(read_only=True).get("proxy_ca_sha256") == "a" * 64
    assert Config(read_only=True).get("groq_api_key") == "gsk_test"
