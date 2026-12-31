# Security self-audit

Audit of CodeGuardian's own attack surface, 2026-12-31, on branch
`launch/ready`. CodeGuardian reviews untrusted code, so the reviewed
repository, imported findings, downloaded artifacts and the local browser
session are all treated as hostile input. Every fix below has a regression
test in `tests/test_security_self_audit.py` (plus `tests/test_sbom.py`).

## Method

- Self-scan: `python -m codeguardian scan . --json` — **0 findings** before
  and after the fixes. The release workflow also runs
  `scan . --fail` on the built executable.
- Manual review of each surface: local server, clone-by-URL, self-update,
  HTML report, audit log, file access, test sandbox, model/runtime
  downloads, AI endpoints.
- Dependency audit (below) and a generated SBOM
  ([sbom.cdx.json](sbom.cdx.json), reproducible via `scripts/sbom.py`).

## Dependency audit

- **Runtime dependencies: none.** `pyproject.toml` declares
  `dependencies = []`; the shipped code is Python standard library only.
  There is no runtime dependency CVE surface to audit.
- **Development/CI tools** are pinned with hashes in `requirements.txt`
  (pytest 9.1.1, ruff 0.17.8, setuptools 84.2.1, wheel 0.48.0, Pygments
  2.20.0, packaging 26.3, pluggy 1.6.0, iniconfig 2.3.0, colorama 0.4.6 on
  Windows) and CI installs them with `--require-hashes --only-binary=:all:`.
  They are not shipped in the release executables; the SBOM lists them with
  scope `excluded` and their hashes.
- **Downloaded on demand, pinned by SHA-256 in code:** llama.cpp `b13842`
  (7 platform/GPU assets) and three GGUF models. All are in the SBOM with
  hashes, sizes and distribution URLs.
- **Not pinned:** PyInstaller (and the Python 3.12 patch version) in the
  release workflow. The PyInstaller bootloader is part of the shipped
  binary, so this is the largest remaining supply-chain gap; the SBOM
  records it without inventing a version. Pin it before the first signed
  release (see [apply-release-workflow.md](apply-release-workflow.md)).
- **Limitation:** `pip-audit` was not available in the audit environment
  and no network advisory lookup was performed, so the dev-tool versions
  above were reviewed manually (pinning, hashes, scope) but not checked
  against a live vulnerability database. Recommended: add a CI job running
  `pip-audit --require-hashes -r requirements.txt` (or equivalent) so this
  is checked continuously rather than per release.

## Findings fixed

| # | Surface | Issue | Fix |
| --- | --- | --- | --- |
| 1 | Local server | The per-launch session token was embedded in the served `index.html`. Any other local user/process that can reach the loopback port could fetch `/`, read the token, and then read findings or accept fixes as the user. Host/Origin checks stop websites and DNS rebinding, not local processes. | Token is never served. It travels only in the launch URL printed in the terminal; the page moves it to `sessionStorage` and strips it from the address bar. |
| 2 | Local server | No request timeout: a connection drip-feeding a request held a handler thread forever (slow-loris). | `Handler.timeout = 30`. |
| 3 | Clone by URL | Loopback/link-local hosts were accepted, including cloud metadata (`169.254.169.254`) and IPv4-mapped IPv6 forms; non-canonical IPv4 hosts (`2130706433`, `0x7f.0.0.1`, `0177.0.0.1`) that curl/git read as `127.0.0.1` passed validation unseen. A pasted URL could turn the clone into a request against local services. | Refuse loopback, link-local, multicast, unspecified and reserved IP literals (after unwrapping IPv4-mapped IPv6), `localhost` names, and non-canonical numeric hosts. RFC1918 stays allowed for self-hosted company git (documented below). |
| 4 | Git invocation | `git ls-files` in a reviewed repository, and `git status` in a clone, ran with the repository's own `.git/config` in force. Config keys such as `core.fsmonitor` or `core.hooksPath` are command-execution vectors if a hostile repo (or an accepted fix touching `.git/config`) sets them; inherited `GIT_*` environment could also redirect git. | All git invocations now pass `-c core.fsmonitor=false`, `core.hooksPath=<devnull>`, `core.untrackedCache=false`, `credential.helper=` (plus `protocol.allow=never` for listing), and the listing path scrubs `GIT_*` from the environment. Clone already isolated config; status/rev-parse now get the same overrides. |
| 5 | Audit log | A planted `.codeguardian` symlink (or symlinked `audit.jsonl`) in a hostile repo redirected decision-log appends/reads outside the project. The log was also read unbounded, so a planted giant file could exhaust memory. | Symlinked directory or file is refused in `record`, `verify` and report loading; reads are capped at 16 MiB. |
| 6 | HTML report | The audit-verification entry count was interpolated unescaped when supplied as a mapping — a string value would inject markup into the report. Bidi override characters in repo-controlled text could visually reorder paths/titles (Trojan Source style). | Count is coerced to a non-negative int; bidi overrides/isolates are stripped from all escaped values. (Everything else was already escaped, enum-like values allowlisted, CSP `default-src 'none'`.) |
| 7 | Model/runtime download | The downloader streamed without a size bound and only checked size/hash at the end: a hostile or broken server could fill the disk. Redirects could also downgrade https to http. | Abort and delete as soon as received bytes exceed the pinned size; refuse a final URL that is not https. |
| 8 | Self-update | Asset URLs allowed explicit non-standard ports; the `gh attestation verify` child inherited `GH_HOST`/`GH_CONFIG_DIR`, which can redirect verification to another host; a corrupt/encrypted ZIP raised a raw traceback; `UpdateError` was not a `GuardianError`, so update failures tracebacked in the CLI. | Only port 443 (or none); verifier environment scrubbed of tokens and redirection variables; unusable archives are a clean refusal; `UpdateError` is a `GuardianError` (one clean line, exit 2). |
| 9 | Test sandbox | The throwaway copy excluded `.env*`, `*.pem`, `*.key`, but other credentials (`id_rsa`, `.aws/`, `.ssh/`, `*.p12`, `.npmrc`, …) were copied into the container where untrusted tests run. No network, but pass/fail/count output is an oracle channel. | Credential files/directories are never copied. |

## Surfaces reviewed, no change needed

- **Local server:** binds `127.0.0.1` only; exact `Host` check (DNS
  rebinding), `Origin` + token on every POST, token compared with
  `compare_digest`, 256 KiB JSON body cap, fixed asset/API paths (no path
  traversal), strict CSP (`default-src 'none'`, `frame-ancestors 'none'`),
  `nosniff`, `no-referrer`, `Cache-Control: no-store`. UI inserts all
  project text with `textContent`.
- **Clone:** https only, no embedded credentials, URL rebuilt from validated
  parts, `--depth=1 --single-branch --no-tags --no-recurse-submodules
  --template=`, isolated git config (no `insteadOf` rewrites, credential
  helpers or template hooks), only the https transport allowed, private
  temp folder (`0700`), process-tree kill on timeout, credentials scrubbed
  from git output. Hooks are not cloned and never run.
- **Self-update:** allowlisted GitHub hosts with redirect re-validation,
  bounded reads, checksum before use, attestation verification pinned to
  this repo and workflow (fail-closed when `gh` is present), exactly one
  expected ZIP member extracted with symlink/traversal/size checks, atomic
  replace with rollback, downloaded code never executed by the updater.
- **File access:** symlink components and paths outside the project refused,
  512 KiB / 5000-file caps, atomic writes preserving permissions, accept
  requires the digest of the diff the human saw and an unchanged base file.
- **Sandbox:** `--network none --read-only --cap-drop ALL
  --security-opt no-new-privileges`, unprivileged user, memory/CPU/pids
  limits, `--pull never`, image name validated, Docker host restricted to
  unix/npipe sockets.
- **AI:** cloud providers only when named explicitly; secrets redacted
  before sending (pattern-based, not a guarantee — stated in the README);
  local llama-server on loopback with a per-launch API key; no redirects or
  environment proxies on credential-bearing requests.
- **Imported findings (SARIF/Sonar):** 24 MiB cap, paths normalised inside
  the project, malformed entries skipped, fields truncated.

## Residual risks (accepted, documented)

- **Clone DNS rebinding:** a public hostname resolving to a private address
  is not blocked (git resolves it; pinning the address would break TLS
  verification and legitimate LAN hosts). RFC1918 IP literals are allowed
  deliberately for company git servers. The clone only ever speaks the git
  https protocol to the URL the user typed, with a timeout and no
  credentials.
- **Token visibility:** the launch URL (with token) appears in the terminal
  and briefly in browser history before the page strips it; it then lives
  in `sessionStorage` for the tab. Anyone who can read the user's terminal
  or browser profile already has the user's session.
- **llama-server API key in argv:** visible to other local users via the
  process list on some systems. It only guards a loopback inference server
  holding no credentials; the model itself is not secret.
- **Same-user trust:** the update cache, model cache and `gh`/`git` binaries
  on `PATH` are trusted to the extent the user's own account is. A process
  already running as the user can replace files between verification and
  use (TOCTOU); that is outside the threat model.
- **Audit log is hash-chained, not signed:** anyone with write access to the
  project can rewrite the whole log and recompute the chain. It detects
  edits, it does not prove authorship. The HTML report says so too.
- **Unsigned platforms:** Windows (until SignPath approval) and macOS (no
  Developer ID/notarization) binaries rely on the Cosign-signed
  `SHA256SUMS.txt` and provenance attestations. See
  [signing.md](signing.md).
- **Update without `gh`:** signature status is reported as `unavailable`
  (never silently "verified") and the CLI warns; `--require-signature`
  makes it fatal. Checksum-only verification proves integrity, not
  authenticity.

## Verification

```bash
python -m pytest tests/test_security_self_audit.py tests/test_sbom.py \
  tests/test_app.py tests/test_clone.py tests/test_audit.py \
  tests/test_report_html.py tests/test_models.py tests/test_update.py \
  tests/test_runtime.py -q
ruff check .
python -m codeguardian scan . --fail
python scripts/sbom.py --check
```
