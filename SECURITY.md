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
  is anonymous unless a token was stored with
  `agent-reach configure github-token`, or env-token use is opted in via
  `AGENT_REACH_GITHUB_USE_ENV_TOKEN=1` /
  `agent-reach configure github-use-env-token true`.
- **Setup does not write agent skill directories by default.** Use
  `agent-reach setup --install-skill`; the skill location can be changed
  with `AGENT_REACH_SKILL_DIR` or `agent-reach configure skill-dir <path>`.
- **Downloads are pinned.** Upstream tools install at tested versions with
  exact transitive pins; the OpenCLI extension is pinned by release tag,
  asset name and SHA-256 and refused on mismatch. ffmpeg is a system
  prerequisite and is never downloaded.
- **Credentials are plaintext on disk** (browser profile, `session.json`,
  native-tool session homes, `config.yaml`), restricted to owner-only
  permissions (0600 files / 0700 directories on POSIX). Encrypted storage
  is planned but not yet implemented; protect the home directory accordingly.
- **Third-party data flows (not yet opt-in gated; batch 2):** the web
  channel sends search queries to Exa and page URLs to Jina Reader;
  Xiaoyuzhou transcription sends audio to Groq when a key is configured.
  Do not use these channels for sensitive topics until backend choice /
  explicit opt-in lands.
