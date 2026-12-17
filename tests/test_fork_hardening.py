# -*- coding: utf-8 -*-
"""Fork hardening batch 1: opt-ins, pinned downloads, private permissions."""

import os
import stat

import pytest


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    for var in ("GH_TOKEN", "GITHUB_TOKEN", "AGENT_REACH_GITHUB_USE_ENV_TOKEN",
                "AGENT_REACH_SESSION_REUSE_SITES", "AGENT_REACH_SKILL_DIR"):
        monkeypatch.delenv(var, raising=False)
    return tmp_path


def test_session_reuse_is_off_by_default_and_per_site_opt_in(home, monkeypatch):
    from agent_reach.runtime import session_reuse

    assert session_reuse.authorized_sites() == set()
    assert not session_reuse.reuse_authorized("xiaohongshu")
    monkeypatch.setenv("AGENT_REACH_SESSION_REUSE_SITES", "xiaohongshu, reddit")
    assert session_reuse.reuse_authorized("xiaohongshu")
    assert session_reuse.reuse_authorized("reddit")
    assert not session_reuse.reuse_authorized("twitter")


def test_source_cookies_never_consults_external_browsers_without_opt_in(home, monkeypatch):
    from agent_reach.backends import opencli
    from agent_reach.runtime import browser, session_reuse

    monkeypatch.setattr(browser, "connected_contexts", lambda: ["daily"])
    monkeypatch.setattr(browser, "bound_context", lambda: "owned")
    monkeypatch.setattr(opencli, "export_site_cookies",
                        lambda *a: pytest.fail("external browser consulted without opt-in"))
    cookies, source = session_reuse._source_cookies("xiaohongshu", ("xiaohongshu.com",))
    assert cookies == [] and source == "saved-profile"


def test_github_env_token_is_opt_in(home, monkeypatch):
    from agent_reach.channels import github

    monkeypatch.setenv("GH_TOKEN", "ambient-secret")
    seen = {}

    def fake_http(url, timeout, headers):
        seen.update(headers)
        return b'{"items": []}'

    monkeypatch.setattr(github, "http_request", fake_http)
    github._api_get("/search/repositories?q=x", 5)
    assert "Authorization" not in seen

    monkeypatch.setenv("AGENT_REACH_GITHUB_USE_ENV_TOKEN", "1")
    github._api_get("/search/repositories?q=x", 5)
    assert seen["Authorization"] == "Bearer ambient-secret"


def test_github_configured_token_is_used_without_env_opt_in(home, monkeypatch):
    from agent_reach.channels import github
    from agent_reach.config import Config

    Config().set("github_token", "configured-secret")
    seen = {}
    monkeypatch.setattr(github, "http_request",
                        lambda url, timeout, headers: seen.update(headers) or b"{}")
    github._api_get("/repos/a/b", 5)
    assert seen["Authorization"] == "Bearer configured-secret"


def test_setup_does_not_write_skill_dirs_by_default(home, monkeypatch):
    from agent_reach.runtime import manage

    monkeypatch.setattr(manage, "_install_channel", lambda ch: [])
    monkeypatch.setattr(manage, "_channels", lambda: [])
    result = manage.setup()
    assert result["skill"]["skipped"] is True
    assert not (home / ".agents").exists()

    result = manage.setup(install_skill=True)
    assert result["skill"]["installed"] is True
    assert (home / ".agents" / "skills" / "agent-reach" / "SKILL.md").is_file()


def test_skill_dir_is_configurable(home, monkeypatch, tmp_path):
    from agent_reach.runtime import manage

    custom = tmp_path / "my-skills" / "agent-reach"
    monkeypatch.setenv("AGENT_REACH_SKILL_DIR", str(custom))
    assert manage.skill_dir() == custom
    manage.place_skill()
    assert (custom / "SKILL.md").is_file()


def test_tools_have_transitive_pins_and_ffmpeg_is_system_only():
    from agent_reach.runtime import tools

    assert tools.TOOLS["bili-cli"].dep_pins
    assert all("==" in pin for pin in tools.TOOLS["bili-cli"].dep_pins)
    assert tools.TOOLS["cloakbrowser"].dep_pins
    assert "playwright==1.64.1" in tools.TOOLS["cloakbrowser"].dep_pins
    assert tools.TOOLS["ffmpeg"].package == ""  # no imageio-ffmpeg download


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_tighten_private_tree(home, tmp_path):
    from agent_reach.utils.paths import tighten_private_tree

    root = tmp_path / "creds"
    (root / "sub").mkdir(parents=True)
    secret = root / "sub" / "session.json"
    secret.write_text("{}")
    os.chmod(root, 0o755)
    os.chmod(secret, 0o644)
    tighten_private_tree(root)
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_config_file_is_owner_only(home):
    from agent_reach.config import Config

    cfg = Config()
    cfg.set("groq_api_key", "x")
    assert stat.S_IMODE(cfg.config_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(cfg.config_dir.stat().st_mode) == 0o700
