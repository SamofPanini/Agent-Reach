# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| Latest  | ✅ Yes    |

## Reporting a Vulnerability

If you discover a security vulnerability in Agent-Reach, please report 
it responsibly by using GitHub's private security advisory feature:

👉 **[Report a vulnerability](https://github.com/Panniantong/Agent-Reach/security/advisories/new)**

Please do NOT open a public GitHub issue for security vulnerabilities.

## What to Include

- Description of the vulnerability
- Steps to reproduce
- Affected versions
- Potential impact
- Suggested fix (if any)

## Response Timeline

- Acknowledgement within **48 hours**
- Status update within **7 days**
- Fix timeline communicated within **14 days**

## Scope

The following are considered in scope:
- Authentication and authorization bypass
- Remote code execution
- Path traversal / arbitrary file read
- Server-Side Request Forgery (SSRF)
- Injection vulnerabilities (SQL, command, prompt)
- Sensitive data exposure

## Out of Scope

- Vulnerabilities in dependencies (report to the dependency maintainer)
- Social engineering attacks
- Denial of service via resource exhaustion

## Credits

We appreciate responsible disclosure and will credit researchers 
in our release notes unless anonymity is requested.

## Data flows and opt-ins (fork hardening, batch 1)

- **Cookie copying from other local browsers is off by default.** It only
  happens for sites explicitly authorized via
  `agent-reach login <channel> --import-existing` (one site, one time) or
  `agent-reach configure session-reuse-sites <channel>[,<channel>...]`.
- **Environment GitHub tokens are not read by default.** The GitHub channel
  does not use `GH_TOKEN`/`GITHUB_TOKEN` from the environment unless
  env-token use is opted in (below), and a token stored with
  `agent-reach configure github-token` is used when configured. It is not
  fully anonymous, though: when the `gh` CLI backend runs, gh's own stored
  login (`gh auth login`) is still used, because only the ambient
  environment variables are stripped. Log out of gh, or do not install it,
  if GitHub reads must be anonymous. Env-token opt-in is via
  `AGENT_REACH_GITHUB_USE_ENV_TOKEN=1` /
  `agent-reach configure github-use-env-token true`.
- **Setup does not write agent skill directories by default.** Use
  `agent-reach setup --install-skill`; the skill location can be changed
  with `AGENT_REACH_SKILL_DIR` or `agent-reach configure skill-dir <path>`.
- **Downloads are pinned by version; only some are hash-verified.**
  Upstream tools install at tested versions with exact transitive pins,
  but pip installs lock versions only — no `--require-hashes`, so a
  compromised or re-uploaded artifact at the pinned version would not be
  detected. The OpenCLI extension is pinned by release tag, asset name
  and SHA-256 and refused on mismatch, and the Node.js archive is checked
  against the official SHASUMS256.txt. The CloakBrowser browser binary,
  downloaded by the pinned `cloakbrowser` package, has no hash recorded
  or verified by this fork. ffmpeg is a system prerequisite and is never
  downloaded.
- **Credentials are plaintext on disk** (browser profile, `session.json`,
  native-tool session homes, `config.yaml`), restricted to owner-only
  permissions (0600 files / 0700 directories on POSIX). Encrypted storage
  is planned but not yet implemented; protect the home directory accordingly.
- **Third-party data flows (not yet opt-in gated; batch 2):** the web
  channel sends search queries to Exa and page URLs to Jina Reader
  (on a Jina HTTP 429 the same URL is retried via Exa, so a read URL may
  go to either service);
  Xiaoyuzhou transcription sends audio to Groq when a key is configured.
  Do not use these channels for sensitive topics until backend choice /
  explicit opt-in lands.

## Proxy CA trust and auth relay (fork hardening, batch 2)

- **No CA is imported by default.** If your egress proxy terminates TLS
  with a private CA, authorize exactly one certificate by SHA-256
  fingerprint: `agent-reach configure proxy-ca-sha256 <fingerprint>`
  (or `AGENT_REACH_PROXY_CA_SHA256`). The environment variable takes
  precedence over the saved config — including `AGENT_REACH_PROXY_CA_SHA256=none`,
  which disables the opt-in — and `configure` results name the effective
  source and warn when an env authorization survives clearing the config.
  Only the matching certificate from `SSL_CERT_FILE` is imported, into the
  dedicated browser's own HOME (`~/.agent-reach/browser/home/.pki/nssdb`),
  never the user's general `~/.pki/nssdb`; the import is verified by
  reading the fingerprint back, and any failure aborts the browser launch
  with an explicit error. Certificate errors are never ignored instead.
- **CA rotation and revocation are closed-loop, including live
  sessions.** A running browser loaded its trust store at startup, so
  deleting a CA from the NSS database alone does not revoke it for that
  session. `agent-reach configure proxy-ca-sha256 <new fingerprint>` and
  `... none` therefore terminate the running watcher/browser session and
  verify it is gone, remove the managed certificates and verify none
  remain, and bump a CA config generation recorded at each launch — all
  before reporting success; `ensure_running`/`browser setup`/explicit
  start never reuse a session launched under a previous fingerprint or
  generation (including a pre-upgrade session with no record), they
  close and relaunch it, and failure to close is an explicit error, not
  reuse. Every `configure proxy-ca-sha256` path — env config-only change,
  same-fingerprint shortcut, revocation/rotation — decides and persists
  under the same launch lock, re-reading the effective authorization only
  after the lock is held, so concurrent configure calls cannot judge
  "unchanged" from a stale snapshot and skip termination/cleanup. The
  generation advances only after the new config is persisted, and the
  bump records the fingerprint the new generation belongs to; if
  persisting fails before the atomic replace, the error states the
  config was not committed while the old session was already stopped
  and the managed CA already removed (saved config and generation
  unchanged), if it fails after the replace (permission tightening),
  the error states the config was committed and the generation is still
  advanced so the state converges, and if advancing the generation then
  fails, the error states the config was committed but the generation
  did not advance — neither failure is reported as side-effect-free or
  as a completed revocation. That last state is detectable (the saved
  fingerprint differs from the one the generation was bumped for), so
  re-running `configure proxy-ca-sha256` with the same fingerprint does
  not take the same-fingerprint shortcut: it re-runs termination, NSS
  cleanup, persistence and the generation bump until the generation
  covers the saved config. The next launch imports/verifies the newly authorized
  fingerprint, deletes every other Reach-managed CA, and lists the
  database again to prove only the currently authorized managed CA
  remains; with no fingerprint authorized, launch first removes and
  verifies absent any managed CA left from a revoked authorization. If
  an old CA cannot be removed, launch/configure is refused rather than
  continuing with stale trust, and a cleanup failure keeps the saved
  opt-in, never reported as revoked. Clearing the saved config while
  `AGENT_REACH_PROXY_CA_SHA256` still authorizes a CA is reported as a
  config-only change (`revoked_effective: false`, env warning): the
  effective authorization and any running session remain under the env
  value until it is unset and revocation is re-run. Deleting
  `~/.agent-reach/browser/home` entirely also removes the trust. An older
  fork version may have imported CAs into the ordinary HOME's
  `~/.pki/nssdb`; current code never touches that database and does not
  auto-clear it — `configure proxy-ca-sha256` surfaces a manual-migration
  hint when such a database exists, and those certificates must be
  inspected/removed manually if unwanted.
- **Config writes are serialized read-merge-write transactions.**
  `config.yaml` holds credentials and the CA opt-in, so every writer —
  ordinary `configure` keys, `configure proxy-ca-sha256`, and direct
  `Config` saves — takes the same cross-process transaction lock
  (`config.yaml.lock` beside the config file, owner-only, symlinks
  rejected), re-reads the file from disk inside the lock, merges only
  its own key change into that fresh snapshot, and atomically replaces
  the file before releasing the lock. Atomic replacement alone would
  not stop two writers holding stale snapshots from overwriting each
  other's unrelated keys — for example an ordinary `configure`
  resurrecting a just-revoked CA fingerprint; with the transaction
  lock, concurrent writes of different keys both survive. Lock
  ordering is fixed to prevent deadlock: the browser launch lock
  (`start_lock`) is always taken before the config transaction lock,
  never the reverse. `configure proxy-ca-sha256` holds `start_lock`
  and then takes the transaction lock to persist; ordinary `configure`
  keys and other `Config` writers take only the transaction lock. The
  transaction lock is a leaf lock (no other lock is acquired while it
  is held) and is released by closing its descriptor, so a crashed
  holder leaves no stale lock. Write failures distinguish the phase:
  a failure before the atomic replace is reported as not committed
  (previous file untouched), while a failure of the post-replace
  permission tightening is reported as committed — the new values are
  already in effect on disk — via a `committed` flag on the error, not
  by guessing from the message.
- **Browser CA trust and upstream proxy TLS are separate.** The
  fingerprint opt-in above selects one CA for the browser's NSS database
  (trust for sites reached through a TLS-terminating proxy). It does not
  pin the relay's connection to an `https` upstream proxy: that hop is
  verified against the system roots plus `SSL_CERT_FILE` when set, and a
  verification failure (or an unloadable `SSL_CERT_FILE`) refuses the
  connection before any credentials are sent.
- **Authenticated proxies go through a loopback relay** owned by the
  browser watcher: the browser connects to `127.0.0.1` on a random port
  without credentials, and only the relay adds `Proxy-Authorization`.
  Credentials are handed to the watcher through a one-shot 0600 file
  (deleted on read), never via process arguments or environment, and
  are stripped from the watcher/browser environment. If a proxy is
  configured but the handoff cannot be delivered or read (spawn failure,
  unreadable or empty handoff file), startup fails explicitly and the
  handoff file is cleaned up — the browser is never launched directly as
  a silent fallback. Handoff deletion failure is never silently ignored:
  the watcher refuses to launch if it cannot delete the file after
  reading it, the parent retries deletion on its failure paths, and both
  warn with the file path but never the credential value. Any leftover
  `.proxy-handoff-*` file is recycled (deleted) at the next launch
  before a new handoff is written; one that still cannot be deleted
  blocks that launch with an explicit error naming the file for manual
  removal, rather than accumulating credential files unnoticed. This is
  best-effort cleanup with explicit failure, not a guarantee against a
  filesystem that refuses deletion. The relay accepts `CONNECT` to ports
  80/443/8080/8443 only, caps concurrent connections, applies
  handshake/connect/idle timeouts, and lives only as long as the browser
  session. The POSIX system-Chrome pipe fallback uses the same relay;
  the Windows system-Chrome fallback has no relay owner and refuses
  authenticated proxies explicitly instead of dropping their credentials.
- **Cleartext credentials are off by default.** Basic credentials are
  sent only over verified TLS to an `https` proxy, unless one exact local
  endpoint is explicitly approved:
  `agent-reach configure proxy-allow-plaintext-local <host:port>`
  (or `AGENT_REACH_PROXY_ALLOW_PLAINTEXT_LOCAL`, which takes precedence
  over the saved config). Approval requires both the exact host:port
  match and every resolved address being non-global
  (loopback/private/link-local), re-checked per connection; "non-global"
  alone never approves cleartext, and a listed public endpoint is still
  refused. That approved hop is still cleartext on the local network —
  prefer an https proxy where possible. Authenticated proxies of other
  schemes (e.g. SOCKS) are refused explicitly rather than silently
  dropping their credentials.
- **Residual risk — no caller authentication, shared hosts unsupported:**
  the relay cannot authenticate its caller. A per-session token cannot be
  carried by Chrome's `--proxy-server` flag, and the Playwright proxy-auth
  interceptor is the mechanism that already failed against authenticated
  egress proxies (the reason this relay exists), so token authentication
  is not viable for the supported browser paths; the mitigations are the
  random loopback port, session-only lifetime, CONNECT port allowlist and
  connection caps. Any process in the same network namespace that finds
  the port while the browser session lives can use the relay as a CONNECT
  proxy (it cannot read the credentials from it). Do not use an
  authenticated proxy through Agent Reach on a shared host with untrusted
  same-account or same-network-namespace processes; that environment is
  outside the supported boundary. The relay is a local auth gateway for
  one browser, not an isolation boundary against local processes.
  Acceptance of this batch is scoped to a dedicated, isolated
  environment (single user, no untrusted local processes in the same
  network namespace); shared-host use with real credentials remains
  unsupported and is not claimed safe by the CA/handoff fixes above.

## Self-upgrade, skill refresh and the debug port (fork hardening, batch 3)

- **Self-upgrade is disabled; `update` never installs upstream.** This
  fork's version carries a fork marker (e.g. `1.6.3.post1` on upstream
  1.6.2). `agent-reach update` and `update --check` only report whether
  upstream published a newer release, then `update` syncs the added
  channels' tools exactly like `update --sync-only`, whatever the install
  method (uv, pip, pipx, editable). It never downloads or installs an
  upstream build over this one; moving to a newer fork build is a
  deliberate manual install.
- **`sync` refreshes an already-installed skill.** `agent-reach update`
  (including `--sync-only`) rewrites the skill files in the agent skill
  directories where the skill is already installed, so local edits there
  are overwritten. It does not install the skill into new directories;
  that stays opt-in via `setup --install-skill` / `skill link`, and a
  directory unlinked with `skill unlink` is not written again.
- **Residual risk — the browser debug port has no authentication.** Which
  backends expose it differs: the default CloakBrowser backend and the
  Windows system-Chrome fallback launch with
  `--remote-debugging-address=127.0.0.1 --remote-debugging-port <port>`
  (default 9222, configurable via `configure browser-port`); the POSIX
  system-Chrome fallback instead uses `--remote-debugging-pipe`, which
  has no listening port. The port description below applies only to the
  port-based backends, not to every backend. The Chrome
  DevTools Protocol on that port requires no credentials: any process on
  the same machine (same network namespace) that connects while the
  browser session lives can fully control the dedicated browser and read
  or write the cookies of sites logged in there. This is the same
  "dedicated, isolated environment only" boundary as the proxy relay
  above, with a wider reach than the relay (which cannot read
  credentials). Do not run browser channels with real logins on a shared
  host with untrusted local processes; that environment is outside the
  supported boundary. The browser is closed after an idle timeout and by
  `agent-reach browser stop`, which ends the exposure.
