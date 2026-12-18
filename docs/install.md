# Install or update Agent Reach (hardened fork)

This is the SamofPanini hardened fork of Panniantong/Agent-Reach. Install only from this fork; following the upstream guide installs the unhardened upstream build and discards the fork hardening. For the AI doing the work. This one guide covers a fresh install, an update, and an upgrade from 1.5 or earlier. Run every command yourself. Each `agent-reach` command (1.6 and later) prints one JSON object; read `ok`, `result` and `error.hint`.

> ⚠️ The PyPI package named `agent-reach` is NOT this project. Never install it from PyPI; only use the GitHub URL below.

## 0. Before you start

- You must be able to run terminal commands. If you can't, tell the user: "Please turn on command execution for me in my settings, then ask again."
- Is it already installed? Run `agent-reach version`:
  - it prints JSON (1.6 and later) → go to [Update](#update).
  - it prints a plain line like `Agent Reach v1.5.0` → go to [Upgrade from 1.5 or earlier](#upgrade-from-15-or-earlier).
  - `agent-reach` is not found → continue below.
- `uv` missing (`uv --version` fails)? Tell the user: "I'm installing uv, a small tool that installs command-line programs. It needs no admin password." Then run:
  - macOS / Linux: `curl -LsSf https://astral.sh/uv/install.sh | sh`
  - Windows: `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"`
  - Still `uv: command not found`? Open a new shell and try again.

## 1. Install and set up

```bash
uv tool install git+https://github.com/SamofPanini/Agent-Reach@66778d29d202e8d0ba62cf17a5b7c7b53bae6703
agent-reach setup
```

This installs a pinned source commit of the hardened fork (version 1.6.2.post1), not a release download: this fork publishes no GitHub releases, so any `releases/latest/...` URL is a dead link. `git` must be on PATH (uv clones the repository), and uv builds the package from source. After installing, run `agent-reach version` and confirm it reports 1.6.2.post1.

`agent-reach` not found after install? Run `uv tool update-shell` and open a new shell.

`setup` turns on the default channels. Installing the agent skill is opt-in (`setup --install-skill`).

## 2. Report to the user

Show `result.installation_report.markdown` to the user as is. The program generates it; do not rewrite, reorder or add to it.

## Update

```bash
agent-reach update
```

It syncs every added channel's tools and refreshes an installed skill, and reports whether upstream published a newer release. This fork never self-upgrades or installs upstream code over itself; moving to a newer fork build is a deliberate manual install of that build. Tell the user each line of `result.user_actions`, and show `result.installation_report.markdown` as is when it is present. If it fails, `error.hint` holds the exact command to run.

## Upgrade from 1.5 or earlier

1.6 is installed with uv; 1.5 was installed with pipx or pip. Tell the user: "This is a big upgrade. Your keys and settings are kept; I'm moving Agent Reach to the new installer." Then:

1. Install uv if it is missing (see step 0).
2. Install 1.6:
   ```bash
   uv tool install --force git+https://github.com/SamofPanini/Agent-Reach@66778d29d202e8d0ba62cf17a5b7c7b53bae6703
   ```
3. Open a new shell and check `agent-reach version` prints JSON. If it still prints the old line, run `uv tool update-shell`, open a new shell and check again.
4. Run `agent-reach setup`. It keeps `~/.agent-reach/config.yaml`, removes the old Agent Reach program (only Agent Reach itself, never the user's other tools) and refreshes the skill for every AI.
5. Show `result.installation_report.markdown` to the user as is. It explains what changed and which old channels they can add back.

## Later

- The user just says what they want, e.g. "add Xiaohongshu" → `agent-reach add <channel>`; "remove V2EX" → `agent-reach remove <channel>`.
- Keys are entered by the user, e.g. a Groq key for Xiaoyuzhou transcription: `agent-reach configure groq-key`.
- Everything else (usage, login, browser) is covered by the installed skill.

Problems and rolling back: [troubleshooting.md](troubleshooting.md).
