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


def test_proxy_relay_injects_auth_upstream():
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
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        if "-L" in argv and "-n" in argv:
            return sp.CompletedProcess(argv, 0, stdout=f"Fingerprint (SHA-256):\n        {fingerprint}\n")
        return sp.CompletedProcess(argv, 0, stdout="")

    monkeypatch.setattr(browser.subprocess, "run", fake_run)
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


def test_relay_rejects_non_connect_and_bad_port():
    import socket

    from agent_reach.runtime import browser_watcher

    received = {}
    port = _relay_upstream(received)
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
