"""Version notices from an explicit update --check only; no background process.

This is a hardened fork: the upstream repository below is consulted for
*information* only (is a newer upstream release out?). Nothing here, and
nothing in `agent-reach update`, ever downloads or installs upstream code
over this build; see manage.update().
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from typing import Optional

from agent_reach import __version__
from agent_reach.utils.paths import (
    PrivatePathError,
    atomic_write_private_text,
    make_private_dir,
    read_small_text_no_follow,
)

from . import state

#: Upstream, for release information only — never an install source.
REPO = "Panniantong/Agent-Reach"
FETCH_TIMEOUT = 10.0
NOTES_MAX = 2000


def cache_path() -> Path:
    return state.root() / "update-check.json"


def version_tuple(v: str) -> tuple:
    """Comparable tuple for "1.6.2" and fork builds like "1.6.2.post1".

    A .postN fork build sorts after its upstream base and before the next
    upstream release: (1, 6, 2) < (1, 6, 2, 1) < (1, 6, 3). Anything else
    unparsable returns () so callers treat it as "no known version".
    """
    text = str(v).strip().lstrip("v")
    base, sep, post = text.partition(".post")
    try:
        parts = tuple(int(x) for x in base.split("."))
        if sep:
            parts += (int(post),)
    except ValueError:
        return ()
    return parts


def fetch_latest(timeout: float = FETCH_TIMEOUT) -> dict:
    """{latest, notes} of the latest GitHub release. Raises on network errors."""
    req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/releases/latest",
                                 headers={"User-Agent": "agent-reach", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        rel = json.loads(resp.read())
    return {"latest": str(rel.get("tag_name", "")).lstrip("v"), "notes": (rel.get("body") or "")[:NOTES_MAX]}


def write_cache(info: dict) -> None:
    make_private_dir(state.root())
    state.remember_path(cache_path(), "explicit update check")
    atomic_write_private_text(cache_path(), json.dumps(
        {"checked_at": state.now(), "latest": info["latest"], "notes": info["notes"]}, ensure_ascii=False))


def read_cache() -> Optional[dict]:
    try:
        data = json.loads(read_small_text_no_follow(cache_path(), max_bytes=64 * 1024) or "null")
    except (OSError, ValueError, PrivatePathError):
        return None
    return data if isinstance(data, dict) else None


def notice() -> Optional[dict]:
    """{current, latest, notes} when the cached latest release is newer than this version."""
    data = read_cache()
    if not data:
        return None
    latest = str(data.get("latest") or "")
    current = version_tuple(__version__)
    if not current or version_tuple(latest) <= current:
        return None
    return {"current": __version__, "latest": latest, "notes": str(data.get("notes") or "")}
