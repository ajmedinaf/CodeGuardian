# CodeGuardian 2.0.0

Deterministic security findings, a concrete proposed patch for each one, and
a human who decides which patches to apply. Nothing changes in your project
until you press **Accept**, every accepted change can be undone, and every
decision is written to a hash-chained audit log.

CodeGuardian runs locally. There are no accounts, no telemetry and no runtime
dependencies: the rule-based review works fully offline, and the optional AI
proposals run on a local model unless you explicitly choose a cloud provider.

## Highlights

- **139 deterministic rules** across Python, JS/TS, Go, PHP, Ruby, C/C++, C#,
  Java, supply-chain/CI/IaC configuration, and agent configuration files
  (invisible Unicode, dangerous MCP servers, prompt-injection patterns,
  symlinks escaping the repository). Taint is tracked inside each file;
  comments and string contents are masked first, so examples in comments do
  not fire. Precision and recall on the labelled corpus in `benchmarks/` are
  measured, not asserted.
- **Review in the browser, one diff at a time.** Accept carries a fingerprint
  of exactly the diff you saw; if the file or the proposal changed since,
  nothing is written. Rejecting never writes to a file, and look-alike
  findings can be dismissed together.
- **Local AI in tiers.** Findings that need judgement use a local coding model
  sized to your machine (Lite 3B / Standard 7B / Pro 30B-A3B). The model and
  the pinned llama.cpp runtime are downloaded once, SHA-256 verified, and run
  on loopback with a per-launch API key. No Ollama, no account. An Enterprise
  tier points at a company server on the LAN; Anthropic/OpenAI are opt-in by
  name (`--ai anthropic|openai`) and only ever see the code around the
  finding you open, with recognised secrets redacted.
- **Review a repository by URL.** `codeguardian https://github.com/owner/repo`
  shallow-clones into a private temporary folder and reviews it there. The
  clone is deleted on exit unless you keep it or applied fixes inside it.
  Only public https repositories; loopback and link-local addresses are
  refused.
- **CI-friendly scanning.** `codeguardian scan . --fail` for a hard gate,
  `--baseline` to fail only on *new* findings, `--sarif` for GitHub code
  scanning, `--report` for a standalone printable HTML report (no JavaScript,
  no external resources), and `--findings` to review SARIF or SonarQube
  results from other analysers in the same UI.
- **Optional test sandbox.** With Docker available, proposals can be checked
  by running the project's tests on a throwaway copy in a locked-down
  container: no network, no credentials, no capabilities.
- **Verified self-update.** `codeguardian update` downloads the platform ZIP
  from GitHub Releases only after its SHA-256 matches `SHA256SUMS.txt`, and
  verifies the Sigstore-backed build provenance attestation when the `gh`
  CLI is available (`--require-signature` makes that mandatory).
  `CODEGUARDIAN_NO_UPDATE_CHECK=1` disables update checks entirely.

## Downloads and verification

Standalone executables for Windows (`windows-x86_64`), Linux (`linux-x86_64`)
and macOS (`macos-arm64`), plus `SHA256SUMS.txt`. Double-clicking opens the
local browser review UI; `codeguardian demo` tries it on a deliberately
vulnerable sample shop, offline.

Signing status, stated plainly (full policy in
[docs/signing.md](signing.md)):

- **Linux:** the ZIP and `SHA256SUMS.txt` are signed with Sigstore/Cosign
  keyless signing in GitHub Actions; the `.sigstore.json` bundles are
  attached to the release. Verification commands are in `docs/signing.md`.
- **Windows:** not yet Authenticode-signed. Signing through SignPath
  Foundation is wired into the release workflow and activates once the
  project is approved and configured; until then SmartScreen may warn.
  Verify the download against `SHA256SUMS.txt`.
- **macOS:** not signed or notarized; Gatekeeper will warn. Verify against
  `SHA256SUMS.txt` (itself Cosign-signed) and the GitHub build provenance
  attestation (`gh attestation verify <file> --repo ajmedinaf/CodeGuardian`).

## Behaviour changes to know about

- The review UI address printed in the terminal now carries the per-launch
  session token (`http://127.0.0.1:<port>/?token=…`). Open that exact
  address; the page strips the token from the address bar and keeps it for
  the tab session. The token is no longer embedded in the served page, so
  another local process cannot fetch it.
- Repository URLs pointing at loopback, link-local (including cloud metadata
  addresses) or non-canonical IP hosts are refused. Self-hosted git servers
  on a company LAN (RFC1918) still work.

## Limits

The rules are precise rather than exhaustive, and are not a replacement for a
full SAST. Taint does not cross functions or files; authorization/IDOR,
business-logic races, memory safety beyond banned C APIs and dependency CVEs
are out of scope by design. Files over 512 KiB, non-UTF-8 files and symlinks
are skipped and the skip is reported, never silently counted as clean.
"No findings" means the rules found nothing in the scanned files — not that
the code is free of problems.

## Install from source

Needs Python 3.11+. No dependencies.

```bash
git clone https://github.com/ajmedinaf/CodeGuardian
cd CodeGuardian
python -m codeguardian demo
```

Licensed under the MIT License.
