# -*- coding: utf-8 -*-
"""Tests for Agent Reach config module."""

import pytest

from agent_reach.config import Config, ConfigReadOnlyError, ConfigSecurityError


@pytest.fixture
def tmp_config(tmp_path):
    """Create a Config with a temporary directory."""
    config_file = tmp_path / "config.yaml"
    return Config(config_path=config_file)


class TestConfig:
    def test_init_is_read_only_on_disk_until_first_save(self, tmp_path):
        config_file = tmp_path / "subdir" / "config.yaml"
        Config(config_path=config_file)
        assert not config_file.parent.exists()

    def test_read_only_config_never_creates_or_changes_files(self, tmp_path):
        config_file = tmp_path / "subdir" / "config.yaml"
        config = Config(config_path=config_file, read_only=True)

        assert config.get("missing") is None
        assert not config_file.parent.exists()
        with pytest.raises(ConfigReadOnlyError):
            config.set("secret", "value")
        assert not config_file.parent.exists()

    def test_set_and_get(self, tmp_config):
        tmp_config.set("test_key", "test_value")
        assert tmp_config.get("test_key") == "test_value"

    def test_get_default(self, tmp_config):
        assert tmp_config.get("nonexistent") is None
        assert tmp_config.get("nonexistent", "default") == "default"

    def test_get_from_env(self, tmp_config, monkeypatch):
        monkeypatch.setenv("TEST_ENV_KEY", "env_value")
        assert tmp_config.get("test_env_key") == "env_value"

    def test_config_file_priority_over_env(self, tmp_config, monkeypatch):
        monkeypatch.setenv("MY_KEY", "from_env")
        tmp_config.set("my_key", "from_config")
        assert tmp_config.get("my_key") == "from_config"

    def test_save_and_load(self, tmp_config):
        tmp_config.set("key1", "value1")
        tmp_config.set("key2", 42)

        # Create new config from same file
        config2 = Config(config_path=tmp_config.config_path)
        assert config2.get("key1") == "value1"
        assert config2.get("key2") == 42

    def test_delete(self, tmp_config):
        tmp_config.set("to_delete", "value")
        assert tmp_config.get("to_delete") == "value"
        tmp_config.delete("to_delete")
        assert tmp_config.get("to_delete") is None


    def test_save_creates_file_with_restricted_permissions(self, tmp_path):
        import stat
        import sys
        config_file = tmp_path / "secure_config.yaml"
        config = Config(config_path=config_file)
        config.set("secret_key", "my-secret")

        if sys.platform != "win32":
            mode = config_file.stat().st_mode
            # File should be owner-only read/write (0o600)
            assert not (mode & stat.S_IRGRP), "group read should not be set"
            assert not (mode & stat.S_IROTH), "other read should not be set"

    def test_save_tightens_existing_config_file_permissions(self, tmp_path):
        import os
        import stat
        import sys

        config_file = tmp_path / "secure_config.yaml"
        config_file.write_text("twitter_auth_token: old\n", encoding="utf-8")
        if sys.platform != "win32":
            os.chmod(config_file, 0o644)

        config = Config(config_path=config_file)
        config.set("twitter_auth_token", "new-secret")

        if sys.platform != "win32":
            mode = config_file.stat().st_mode
            assert not (mode & stat.S_IRGRP), "group read should be removed"
            assert not (mode & stat.S_IROTH), "other read should be removed"

    def test_config_dir_has_restricted_permissions(self, tmp_path):
        import stat
        import sys

        config_file = tmp_path / "private" / "config.yaml"
        config = Config(config_path=config_file)
        config.set("key", "value")

        if sys.platform != "win32":
            mode = config_file.parent.stat().st_mode
            assert not (mode & stat.S_IRGRP), "group read should not be set"
            assert not (mode & stat.S_IXGRP), "group execute should not be set"
            assert not (mode & stat.S_IROTH), "other read should not be set"
            assert not (mode & stat.S_IXOTH), "other execute should not be set"

    def test_load_refuses_symlink_config_path(self, tmp_path):
        victim = tmp_path / "victim.yaml"
        victim.write_text("secret: victim-data\n", encoding="utf-8")
        config_file = tmp_path / "config.yaml"
        try:
            config_file.symlink_to(victim)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not supported on this platform")

        with pytest.raises(ConfigSecurityError, match="符号链接"):
            Config(config_path=config_file)
        assert victim.read_text(encoding="utf-8") == "secret: victim-data\n"

    def test_save_refuses_symlink_inserted_after_load(self, tmp_path):
        victim = tmp_path / "victim.yaml"
        victim.write_text("secret: victim-data\n", encoding="utf-8")
        config_file = tmp_path / "config.yaml"
        config = Config(config_path=config_file)
        try:
            config_file.symlink_to(victim)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not supported on this platform")

        with pytest.raises(ConfigSecurityError, match="符号链接"):
            config.set("secret", "new-data")

        assert config_file.is_symlink()
        assert victim.read_text(encoding="utf-8") == "secret: victim-data\n"

    def test_config_directory_symlink_is_rejected(self, tmp_path):
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        linked_dir = tmp_path / "linked"
        try:
            linked_dir.symlink_to(real_dir, target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not supported on this platform")

        with pytest.raises(ConfigSecurityError, match="配置目录"):
            Config(config_path=linked_dir / "config.yaml")
        assert list(real_dir.iterdir()) == []

    def test_config_ancestor_symlink_is_rejected(self, tmp_path):
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        linked_root = tmp_path / "linked-root"
        try:
            linked_root.symlink_to(real_dir, target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not supported on this platform")

        with pytest.raises(ConfigSecurityError, match="符号链接"):
            Config(config_path=linked_root / "nested" / "config.yaml")

    def test_config_load_refuses_non_regular_file(self, tmp_path):
        import os

        if not hasattr(os, "mkfifo"):
            pytest.skip("FIFOs are not supported on this platform")
        config_file = tmp_path / "config.yaml"
        os.mkfifo(config_file)

        with pytest.raises(ConfigSecurityError, match="常规文件"):
            Config(config_path=config_file)

    def test_config_load_is_bounded(self, tmp_path, monkeypatch):
        import agent_reach.config as config_module

        config_file = tmp_path / "config.yaml"
        config_file.write_text("secret: too-long\n", encoding="utf-8")
        monkeypatch.setattr(config_module, "_MAX_CONFIG_BYTES", 4)

        with pytest.raises(ConfigSecurityError, match="大小上限"):
            Config(config_path=config_file)

    def test_save_preserves_previous_file_on_serialization_failure(
        self, tmp_path, monkeypatch
    ):
        config_file = tmp_path / "config.yaml"
        config = Config(config_path=config_file)
        config.set("keep_key", "keep_value")
        previous = config_file.read_bytes()

        def fail_dump(*args, **kwargs):
            raise RuntimeError("simulated write failure")

        monkeypatch.setattr("agent_reach.config.yaml.safe_dump", fail_dump)
        with pytest.raises(RuntimeError, match="simulated"):
            config.set("new_key", "new_value")

        assert config_file.read_bytes() == previous
        assert config.get("new_key") is None
        assert list(tmp_path.glob(".config.yaml.*.tmp")) == []

    def test_atomic_temp_file_is_created_next_to_custom_config_path(
        self, tmp_path, monkeypatch
    ):
        import tempfile

        config_file = tmp_path / "custom" / "nested" / "settings.yaml"
        config = Config(config_path=config_file)
        observed = {}
        real_mkstemp = tempfile.mkstemp

        def spy_mkstemp(*args, **kwargs):
            observed["dir"] = kwargs.get("dir")
            return real_mkstemp(*args, **kwargs)

        monkeypatch.setattr("agent_reach.config.tempfile.mkstemp", spy_mkstemp)
        config.set("key", "value")

        assert observed["dir"] == str(config_file.parent)
        assert config_file.read_text(encoding="utf-8") == "key: value\n"


# ── Dot AR-01 v6: serialized config write transactions ──


class TestConfigTransactions:
    def test_stale_snapshot_set_does_not_overwrite_other_keys(self, tmp_path):
        # Both writers load the same snapshot; the second write must merge
        # its key into the fresh on-disk file instead of replacing the
        # whole file with its stale snapshot. In particular an ordinary
        # key write must not resurrect a just-revoked proxy CA setting.
        config_file = tmp_path / "config.yaml"
        Config(config_path=config_file).set("proxy_ca_sha256", "a" * 64)
        revoker = Config(config_path=config_file)
        ordinary = Config(config_path=config_file)  # stale after revocation
        revoker.delete("proxy_ca_sha256")
        ordinary.set("groq_api_key", "gsk_test")

        reloaded = Config(config_path=config_file, read_only=True)
        assert reloaded.get("proxy_ca_sha256") is None  # revocation kept
        assert reloaded.get("groq_api_key") == "gsk_test"

    def test_stale_snapshot_delete_does_not_overwrite_other_keys(self, tmp_path):
        config_file = tmp_path / "config.yaml"
        Config(config_path=config_file).set("proxy_ca_sha256", "a" * 64)
        rotator = Config(config_path=config_file)
        deleter = Config(config_path=config_file)
        rotator.set("proxy_ca_sha256", "b" * 64)
        deleter.delete("groq_api_key")  # unrelated key, stale snapshot

        reloaded = Config(config_path=config_file, read_only=True)
        assert reloaded.get("proxy_ca_sha256") == "b" * 64  # rotation kept

    def test_save_merges_only_own_changes(self, tmp_path):
        config_file = tmp_path / "config.yaml"
        first = Config(config_path=config_file)
        first.set("keep_key", "keep_value")
        second = Config(config_path=config_file)
        first.set("proxy_ca_sha256", "c" * 64)  # concurrent commit
        second.data["browser_port"] = 9333
        second.save()

        reloaded = Config(config_path=config_file, read_only=True)
        assert reloaded.get("proxy_ca_sha256") == "c" * 64
        assert reloaded.get("browser_port") == 9333
        assert reloaded.get("keep_key") == "keep_value"
        # The saving object now reflects the merged on-disk state.
        assert second.get("proxy_ca_sha256") == "c" * 64

    def test_concurrent_threads_different_keys_no_lost_updates(self, tmp_path):
        import threading

        config_file = tmp_path / "config.yaml"
        Config(config_path=config_file).set("proxy_ca_sha256", "d" * 64)
        errors = []

        def writer(key):
            try:
                for round_ in range(15):
                    Config(config_path=config_file).set(key, round_)
            except Exception as exc:  # surfaced by assertion below
                errors.append(exc)

        def revoker():
            try:
                Config(config_path=config_file).delete("proxy_ca_sha256")
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(f"key_{i}",))
                   for i in range(4)]
        threads.append(threading.Thread(target=revoker))
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert not errors
        reloaded = Config(config_path=config_file, read_only=True)
        for i in range(4):
            assert reloaded.get(f"key_{i}") == 14
        assert reloaded.get("proxy_ca_sha256") is None

    def test_concurrent_processes_different_keys_no_lost_updates(self, tmp_path):
        # Cross-process: the transaction lock is an OS file lock, so two
        # interpreter processes writing different keys (one revoking the
        # CA key, one writing an ordinary key) must not lose each
        # other's updates.
        import os
        import subprocess
        import sys
        from pathlib import Path

        import agent_reach

        config_file = tmp_path / "config.yaml"
        Config(config_path=config_file).set("proxy_ca_sha256", "e" * 64)
        script = (
            "import sys\n"
            "from pathlib import Path\n"
            "from agent_reach.config import Config\n"
            "path, mode = Path(sys.argv[1]), sys.argv[2]\n"
            "for round_ in range(15):\n"
            "    cfg = Config(config_path=path)\n"
            "    if mode == 'revoke':\n"
            "        cfg.delete('proxy_ca_sha256')\n"
            "        cfg.set('revoke_round', round_)\n"
            "    else:\n"
            "        cfg.set('groq_api_key', f'gsk_{round_}')\n"
        )
        env = dict(os.environ)
        package_root = str(Path(agent_reach.__file__).resolve().parent.parent)
        env["PYTHONPATH"] = package_root + os.pathsep + env.get("PYTHONPATH", "")
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        processes = [
            subprocess.Popen(
                [sys.executable, "-c", script, str(config_file), mode],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True)
            for mode in ("revoke", "ordinary")
        ]
        for process in processes:
            _, stderr = process.communicate(timeout=60)
            assert process.returncode == 0, stderr
        reloaded = Config(config_path=config_file, read_only=True)
        assert reloaded.get("proxy_ca_sha256") is None  # revocation kept
        assert reloaded.get("revoke_round") == 14
        assert reloaded.get("groq_api_key") == "gsk_14"

    def test_transaction_lock_blocks_and_times_out_explicitly(
            self, tmp_path, monkeypatch):
        import threading

        import agent_reach.config as config_module
        from agent_reach.config import ConfigWriteError

        config_file = tmp_path / "config.yaml"
        Config(config_path=config_file).set("key", "before")
        monkeypatch.setattr(config_module, "_LOCK_WAIT_SECONDS", 0.3)
        held = threading.Event()
        release = threading.Event()

        def hold_lock():
            with config_module._config_transaction_lock(config_file):
                held.set()
                release.wait(timeout=10)

        holder = threading.Thread(target=hold_lock)
        holder.start()
        try:
            assert held.wait(timeout=10)
            with pytest.raises(ConfigWriteError) as caught:
                Config(config_path=config_file).set("key", "during")
            assert caught.value.committed is False
            assert Config(config_path=config_file,
                          read_only=True).get("key") == "before"
        finally:
            release.set()
            holder.join(timeout=10)
        Config(config_path=config_file).set("key", "after")
        assert Config(config_path=config_file,
                      read_only=True).get("key") == "after"

    def test_lock_file_symlink_is_rejected(self, tmp_path):
        config_file = tmp_path / "config.yaml"
        victim = tmp_path / "victim"
        victim.write_text("victim-data", encoding="utf-8")
        try:
            (tmp_path / "config.yaml.lock").symlink_to(victim)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks not supported on this platform")

        with pytest.raises(ConfigSecurityError):
            Config(config_path=config_file).set("key", "value")
        assert victim.read_text(encoding="utf-8") == "victim-data"
        assert not config_file.exists()

    def test_post_replace_chmod_failure_reports_committed(
            self, tmp_path, monkeypatch):
        import os
        import sys

        from agent_reach.config import ConfigWriteError

        if sys.platform == "win32":
            pytest.skip("post-replace chmod is POSIX-only")
        config_file = tmp_path / "config.yaml"
        config = Config(config_path=config_file)
        config.set("key", "before")

        def fail_chmod(*args, **kwargs):
            raise PermissionError("chmod denied")

        monkeypatch.setattr(os, "chmod", fail_chmod)
        with pytest.raises(ConfigWriteError) as caught:
            config.set("key", "after")
        # The replace already happened: the error must say committed, the
        # new value is on disk, and the in-memory view matches disk.
        assert caught.value.committed is True
        assert Config(config_path=config_file,
                      read_only=True).get("key") == "after"
        assert config.get("key") == "after"

    def test_pre_replace_failure_reports_not_committed(
            self, tmp_path, monkeypatch):
        from agent_reach.config import ConfigWriteError

        config_file = tmp_path / "config.yaml"
        config = Config(config_path=config_file)
        config.set("key", "before")

        def fail_dump(*args, **kwargs):
            raise RuntimeError("simulated write failure")

        monkeypatch.setattr("agent_reach.config.yaml.safe_dump", fail_dump)
        with pytest.raises(ConfigWriteError) as caught:
            config.set("key", "after")
        assert caught.value.committed is False
        assert Config(config_path=config_file,
                      read_only=True).get("key") == "before"
        assert config.get("key") == "before"
