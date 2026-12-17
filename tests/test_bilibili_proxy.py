"""bili-cli subprocesses must honour the environment proxy.

bilibili-api passes proxy="" to aiohttp, overriding trust_env, so behind a
proxy-only egress bili-cli connects directly and fails. The sitecustomize on
bili-cli's PYTHONPATH copies the environment proxy into bilibili-api's
request settings; with no proxy in the environment it is a no-op.
"""

import os
import subprocess
import sys
from pathlib import Path

import agent_reach.runtime.sessions as sessions

SHIM_DIR = Path(sessions.__file__).parent / "no_browser_cookies"

FAKE_BILIBILI_API = """
class _Settings:
    def __init__(self):
        self._proxy = ""
    def get_proxy(self):
        return self._proxy
    def set_proxy(self, proxy):
        self._proxy = proxy

request_settings = _Settings()
"""


def _run_with_fake_api(tmp_path, env_extra):
    (tmp_path / "bilibili_api.py").write_text(FAKE_BILIBILI_API, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
    env["PYTHONPATH"] = os.pathsep.join([str(SHIM_DIR), str(tmp_path)])
    env.update(env_extra)
    out = subprocess.run(
        [sys.executable, "-c",
         "from bilibili_api import request_settings; print(request_settings.get_proxy())"],
        capture_output=True, text=True, env=env, timeout=30,
    )
    assert out.returncode == 0, out.stderr
    return out.stdout.strip()


def test_sitecustomize_ships_next_to_cookie_shadow():
    assert (SHIM_DIR / "sitecustomize.py").is_file()
    assert (SHIM_DIR / "browser_cookie3.py").is_file()


def test_env_proxy_is_injected(tmp_path):
    proxy = "http://proxy.example:3128"
    assert _run_with_fake_api(tmp_path, {"HTTPS_PROXY": proxy}) == proxy


def test_https_proxy_takes_precedence_over_all_proxy(tmp_path):
    env = {"ALL_PROXY": "http://all.example:1", "https_proxy": "http://https.example:2"}
    assert _run_with_fake_api(tmp_path, env) == "http://https.example:2"


def test_no_proxy_env_is_noop(tmp_path):
    assert _run_with_fake_api(tmp_path, {}) == ""
