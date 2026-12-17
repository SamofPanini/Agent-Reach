"""Proxy injection for bili-cli subprocesses (see sessions.session_env).

bilibili-api's AioHTTPClient passes proxy="" explicitly to aiohttp, which
overrides the proxy from the environment (trust_env). On hosts where egress
must go through a proxy (HTTPS_PROXY / ALL_PROXY / HTTP_PROXY), bili-cli
therefore connects directly and fails (e.g. SSL WRONG_VERSION_NUMBER behind
an intercepting egress). Copy the environment proxy into bilibili-api's
request settings at interpreter startup so its requests use it.

Only the environment is read; no proxy address or credential is stored in
code or logs. With no proxy in the environment this is a no-op and behaviour
matches upstream. This file only runs inside bili-cli subprocesses, whose
PYTHONPATH points at this directory.
"""

import os

_PROXY_VARS = (
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "http_proxy",
    "HTTP_PROXY",
)


def _env_proxy() -> str:
    for name in _PROXY_VARS:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return ""


def _apply() -> None:
    proxy = _env_proxy()
    if not proxy:
        return
    try:
        from bilibili_api import request_settings

        if not request_settings.get_proxy():
            request_settings.set_proxy(proxy)
    except Exception:
        # Never break bili-cli startup over proxy injection; without it the
        # behaviour is exactly upstream's.
        pass


_apply()
