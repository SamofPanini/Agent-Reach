# -*- coding: utf-8 -*-
"""Configuration management for Agent Reach.

Stores settings in ~/.agent-reach/config.yaml. Reads never create files or
directories; the private directory is created only on the first write.

Writes are serialized transactions, not just atomic replacements: every
``save``/``set``/``delete`` takes a cross-process file lock
(``config.yaml.lock`` beside the config file), re-reads the current file
from disk inside the lock, merges only this call's change into that fresh
snapshot, and atomically replaces the file before releasing the lock.
Atomic ``os.replace`` alone would not stop two writers holding stale
snapshots from overwriting each other's unrelated keys (for example an
ordinary ``configure`` clobbering a just-revoked proxy CA fingerprint).

Lock ordering (also documented in SECURITY.md): the browser
``start_lock`` is always taken before this config transaction lock, never
the reverse. ``configure proxy-ca-sha256`` holds ``start_lock`` and then
takes the transaction lock to persist; ordinary ``configure`` keys and
other ``Config`` writers take only the transaction lock. The transaction
lock is a leaf lock: no other lock is acquired while it is held (the
state-ledger ``remember_path`` bookkeeping happens before it is taken).
"""

import contextlib
import copy
import os
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

import yaml

from agent_reach.utils.paths import (
    PrivatePathError,
    ensure_no_symlink_path,
    home_dir,
    make_private_dir,
    read_small_text_no_follow,
    set_private_mode,
)

_MAX_CONFIG_BYTES = 1024 * 1024
# Config transactions are short (read-merge-replace); a holder that keeps
# the lock far longer than this is stuck, and failing explicitly beats
# blocking a configure call forever.
_LOCK_WAIT_SECONDS = 30.0
_LOCK_POLL_SECONDS = 0.05


class ConfigError(RuntimeError):
    """Base class for configuration errors safe to show to the user.

    ``committed`` says whether the new config had already replaced the old
    file on disk when the error was raised. It is False unless a
    :class:`ConfigWriteError` reports a post-replace failure, so callers
    never have to guess from the message text.
    """

    committed = False


class ConfigReadOnlyError(ConfigError):
    """Raised when code tries to mutate an explicitly read-only config."""


class ConfigSecurityError(ConfigError):
    """Raised when a config path could redirect credential reads or writes."""


class ConfigWriteError(ConfigError):
    """A config write failed; ``committed`` distinguishes the two phases.

    ``committed=False``: the failure happened before ``os.replace``, so
    the previous file is untouched. ``committed=True``: the new file had
    already replaced the old one and only the post-replace permission
    tightening failed, so the new values are in effect on disk even
    though the call raised. Reporting the second case as "not committed"
    would be false, and callers that track side effects (the proxy CA
    configure path) rely on this flag to report accurately.
    """

    def __init__(self, message: str, *, committed: bool):
        super().__init__(message)
        self.committed = committed


def _reject_symlink(path: Path, label: str) -> None:
    try:
        ensure_no_symlink_path(path, label)
    except PrivatePathError as exc:
        raise ConfigSecurityError(str(exc)) from exc


def _try_lock_fd(fd: int) -> bool:
    """Take an exclusive lock on ``fd`` without blocking (POSIX/Windows)."""
    try:
        if sys.platform == "win32":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


@contextlib.contextmanager
def _config_transaction_lock(config_path: Path) -> Iterator[None]:
    """Serialize one config read-merge-write transaction across processes.

    The lock file lives beside the config file (``config.yaml.lock``) in
    the same private directory, is created owner-only, and symlinks are
    rejected rather than followed. Closing the descriptor releases the
    lock on both POSIX (``flock``) and Windows (``msvcrt.locking``), so a
    crashed holder never leaves a stale lock behind.

    Ordering: browser ``start_lock`` -> this lock, never the reverse (see
    module docstring). This lock is not re-entrant; ``Config`` methods
    take it exactly once per write.
    """
    lock_path = config_path.with_name(config_path.name + ".lock")
    _reject_symlink(lock_path, "配置锁文件")
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(lock_path, flags, stat.S_IRUSR | stat.S_IWUSR)
    try:
        if sys.platform != "win32":
            set_private_mode(fd, 0o600)
        deadline = time.monotonic() + _LOCK_WAIT_SECONDS
        while not _try_lock_fd(fd):
            if time.monotonic() >= deadline:
                raise ConfigWriteError(
                    "配置文件正被其他进程更新，等待超时，本次写入未提交",
                    committed=False,
                )
            time.sleep(_LOCK_POLL_SECONDS)
        yield
    finally:
        os.close(fd)  # closing releases the lock on POSIX and Windows


def _atomic_write_yaml(target: Path, data: dict) -> None:
    """Atomically replace ``target`` with owner-only YAML.

    The temporary file lives beside the target so ``os.replace`` remains an
    atomic same-filesystem operation. Existing symlinks are rejected rather
    than followed or silently replaced.

    Failures before the replace raise :class:`ConfigWriteError` with
    ``committed=False``; a failure of the post-replace permission
    tightening raises it with ``committed=True``, because the new config
    is already in effect on disk at that point.
    """
    _reject_symlink(target, "配置文件")
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    tmp_path = Path(tmp_name)
    committed = False
    try:
        if sys.platform != "win32":
            set_private_mode(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            yaml.safe_dump(
                data,
                handle,
                default_flow_style=False,
                allow_unicode=True,
            )
            handle.flush()
            os.fsync(handle.fileno())

        # Fail closed if a link appeared while serialization was in progress.
        # A later race is still safe: os.replace replaces a directory entry and
        # never follows the symlink into its target.
        _reject_symlink(target, "配置文件")
        os.replace(tmp_path, target)
        committed = True
        if sys.platform != "win32" and stat.S_IMODE(target.stat().st_mode) != 0o600:
            # Too-open mode must be tightened; a refused chmod here is a
            # committed write with loose permissions, reported as such.
            os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)

        # Persist the rename where directory fsync is supported.
        if sys.platform != "win32" and hasattr(os, "O_DIRECTORY"):
            try:
                dir_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
    except ConfigError:
        # Symlink rejection and friends happen before the replace; their
        # committed=False default is already accurate.
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    except Exception as exc:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        if committed:
            raise ConfigWriteError(
                "配置已提交到磁盘，但替换后权限收紧失败："
                f"{exc.__class__.__name__}: {exc}",
                committed=True,
            ) from exc
        raise ConfigWriteError(
            f"配置写入失败，未提交：{exc.__class__.__name__}: {exc}",
            committed=False,
        ) from exc
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class Config:
    """Manages Agent Reach configuration."""

    CONFIG_DIR = home_dir() / ".agent-reach"
    CONFIG_FILE = CONFIG_DIR / "config.yaml"

    def __init__(
        self,
        config_path: Optional[Path] = None,
        *,
        read_only: bool = False,
    ):
        self.config_path = Path(config_path) if config_path else self.CONFIG_FILE
        self.config_dir = self.config_path.parent
        self.read_only = read_only
        self.data: dict = {}
        # Snapshot of the data as last read from / committed to disk.
        # save() diffs against it so only this object's own changes are
        # merged into the fresh on-disk snapshot, never a stale whole file.
        self._disk_snapshot: dict = {}
        self.load()

    def _ensure_dir(self):
        """Create config directory if it doesn't exist."""
        _reject_symlink(self.config_dir, "配置目录")
        make_private_dir(self.config_dir)
        _reject_symlink(self.config_dir, "配置目录")

    def _read_disk_data(self) -> dict:
        """Parse the config file as it currently stands on disk."""
        _reject_symlink(self.config_dir, "配置目录")
        _reject_symlink(self.config_path, "配置文件")
        try:
            payload = read_small_text_no_follow(
                self.config_path,
                max_bytes=_MAX_CONFIG_BYTES,
            )
        except PrivatePathError as exc:
            raise ConfigSecurityError(str(exc)) from exc
        if payload is None:
            return {}

        loaded = yaml.safe_load(payload)
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise ConfigError("配置文件顶层必须是对象")
        if not all(isinstance(key, str) for key in loaded):
            raise ConfigError("配置文件的键必须是字符串")
        return loaded

    def load(self):
        """Load config from YAML file."""
        self.data = self._read_disk_data()
        self._disk_snapshot = copy.deepcopy(self.data)

    def _prepare_write(self):
        """Checks and bookkeeping done before taking the transaction lock.

        The state-ledger ``remember_path`` calls take their own lock, so
        they run here, outside the transaction lock, keeping the
        transaction lock a leaf lock (see module docstring).
        """
        if self.read_only:
            raise ConfigReadOnlyError("当前配置是只读的，不能保存")
        self._ensure_dir()
        if self.config_path == home_dir() / ".agent-reach" / "config.yaml":
            from agent_reach.runtime import state

            state.remember_path(self.config_path, "configuration")
            state.remember_path(
                self.config_path.with_name(self.config_path.name + ".lock"),
                "configuration lock",
            )

    def _transact(self, merge: Callable[[dict], dict]) -> None:
        """Run one serialized read-merge-write transaction.

        Inside the transaction lock the file is re-read from disk and
        ``merge`` applies only this call's change to that fresh snapshot,
        so concurrent writers of other keys are never overwritten. On
        success — and also on a committed-but-post-replace failure, where
        the merged data is already on disk — ``self.data`` is updated to
        the merged result; on an uncommitted failure it is left as the
        caller set it, so the write can simply be retried.
        """
        self._prepare_write()
        merged: Optional[dict] = None
        try:
            with _config_transaction_lock(self.config_path):
                merged = merge(self._read_disk_data())
                _atomic_write_yaml(self.config_path, merged)
        except ConfigWriteError as exc:
            if exc.committed and merged is not None:
                self.data = copy.deepcopy(merged)
                self._disk_snapshot = copy.deepcopy(merged)
            raise
        self.data = copy.deepcopy(merged)
        self._disk_snapshot = copy.deepcopy(merged)

    def save(self):
        """Save this object's changes, merging them into the on-disk config.

        Only keys changed (or removed) relative to the snapshot taken at
        load / last commit are applied, inside the transaction lock, on
        top of whatever other writers committed meanwhile. Unchanged keys
        therefore never revert a concurrent update.
        """
        intended = copy.deepcopy(self.data)
        snapshot = copy.deepcopy(self._disk_snapshot)

        def merge(disk: dict) -> dict:
            merged = dict(disk)
            for key in snapshot:
                if key not in intended:
                    merged.pop(key, None)
            for key, value in intended.items():
                if key not in snapshot or snapshot[key] != value:
                    merged[key] = copy.deepcopy(value)
            return merged

        self._transact(merge)

    def get(self, key: str, default: Any = None) -> Any:
        """Get a config value. Also checks environment variables (uppercase)."""
        # Config file first
        if key in self.data:
            return self.data[key]
        # Then env var (uppercase)
        env_val = os.environ.get(key.upper())
        if env_val:
            return env_val
        return default

    def set(self, key: str, value: Any):
        """Set one config value in a serialized transaction and save."""
        if self.read_only:
            raise ConfigReadOnlyError("当前配置是只读的，不能修改")

        def merge(disk: dict) -> dict:
            merged = dict(disk)
            merged[key] = copy.deepcopy(value)
            return merged

        self._transact(merge)

    def delete(self, key: str):
        """Delete one config key in a serialized transaction and save."""
        if self.read_only:
            raise ConfigReadOnlyError("当前配置是只读的，不能修改")

        def merge(disk: dict) -> dict:
            merged = dict(disk)
            merged.pop(key, None)
            return merged

        self._transact(merge)
