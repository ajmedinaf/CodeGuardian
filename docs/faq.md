# FAQ

## Windows SmartScreen warns / "unknown publisher"
Current Windows builds are not yet Authenticode-signed (SignPath Foundation
signing is wired but inactive until approved — see signing.md). That warning
means "no reputation yet", not "malware found". Only run a ZIP you downloaded
from the official GitHub Releases and whose SHA-256 matches SHA256SUMS.txt
(itself Cosign-signed). If the hash differs, delete it and re-download.
Then: More info -> Run anyway. Never do this for a copy from elsewhere.

## macOS Gatekeeper blocks it
macOS builds are not signed/notarized. Verify SHA256SUMS.txt + provenance
(`gh attestation verify <file> --repo ajmedinaf/CodeGuardian`, signing.md),
then right-click -> Open, or System Settings -> Privacy & Security -> Open Anyway.
Do not disable Gatekeeper globally.

## "Could not listen on port …" / port in use
Default `--port 0` picks a free port. If you pinned one (`--port 8765`) and
it is taken, CodeGuardian exits with that message: omit --port or pick another
0-65535. The server binds 127.0.0.1 only; it is not meant to be exposed.

## Local model does not download / activation fails
`codeguardian models` shows the recommended tier and download size
(Lite ~2.1 GB, Standard ~4.7 GB, Pro ~18.6 GB) plus the llama.cpp runtime
(16-33 MB). Downloads are SHA-256 verified and resumable: re-run
`codeguardian models activate` to resume. Check disk space, network/proxy,
and that your platform is supported (Windows/Linux x64/ARM64, Apple Silicon;
elsewhere use `--ai-endpoint` Enterprise or explicit cloud). Rule fixes work
with no model at all (`--ai none`).

## False positive — how do I suppress one finding?
Reviewed exception, on that line only:
`codeguardian:ignore=<rule-id>`  (rule id is shown with the finding).
Prefer fixing or a baseline over broad suppression; suppression is per rule
per line, so it stays visible in review. To dismiss a whole rule in the UI,
use the rule filter + dismiss-in-view. If it is a genuine false positive,
file a bug with a minimal snippet (see CONTRIBUTING).

## Baseline: fail CI only on new findings
```bash
codeguardian scan . --write-baseline   # writes .codeguardian-baseline.json
git add .codeguardian-baseline.json && git commit
codeguardian scan . --baseline --fail  # new findings only; exit 1 if any
```
Optional PATH after either flag. `--baseline` and `--write-baseline` cannot
combine. Regenerate the baseline deliberately when you accept the current
set; a shrinking baseline is progress, review its diff like code.

## Does my code leave the machine?
No, by default: rules + local model are offline, server is loopback-only.
Only `--ai anthropic|openai` sends the lines around a finding you open
(recognised secrets redacted, pattern-based). Repo-URL review clones shallow
to a temp folder, deleted on exit unless `--keep-clone`.

## Are repeat scans cached? Can I turn that off?
Yes: findings for files whose content hash is unchanged are reused from a
per-user cache directory (rule id, line, confidence only — never source
code, snippets or fix text), invalidated automatically when the rules
change, and uncached files are analysed in parallel. Findings and their
order match a sequential scan. `--no-cache` / `--jobs 1` on `review` and
`scan` (or `CODEGUARDIAN_NO_CACHE=1` / `CODEGUARDIAN_JOBS`) turn both
off; `CODEGUARDIAN_CACHE_DIR` moves the cache. A cache directory inside
the reviewed project is refused.
