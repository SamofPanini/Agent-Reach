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
