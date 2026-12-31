# Changelog
Format: Keep a Changelog. Versioning: SemVer.

## [Unreleased]
### Added
- Incremental scan cache (per-user, content-hash keyed, never stores source
  or snippets) and parallel rule execution: `--no-cache` / `--jobs N`
  (also `CODEGUARDIAN_NO_CACHE=1` / `CODEGUARDIAN_JOBS`); findings and
  their order are identical to a sequential scan. Scan memory is bounded
  on large trees.
- Review UI: windowed finding list (fast at 10k findings), keyboard and
  screen-reader access (roving tabindex, live regions), light theme,
  string catalog ready for i18n (see docs/frontend-ui.md).
- Landing page SEO/social metadata and accessibility fixes; VS Code
  extension icon, menus, lazy activation and actionable CLI errors.
- Getting-started guide, FAQ, CONTRIBUTING, SECURITY, issue/PR templates.
### Changed
- Backend hardening: secret redaction coverage, bounded file listing and
  reads, symlink-safe report/baseline writes, server/clone/CLI shutdown
  bounds. Package is fully typed (`python -m mypy`, strict) with a
  coverage floor in CI configuration.

## [2.0.0]
Source: docs/release-notes-v2.0.0.md (do not duplicate detail here).
### Added
- 139 deterministic rules (Python, JS/TS, Go, PHP, Ruby, C/C++, C#, Java,
  supply-chain/CI/IaC, agent-config dome); intra-file taint, masked comments/strings.
- Browser review one diff at a time; Accept fingerprint, Undo, hash-chained
  audit log (`.codeguardian/audit.jsonl`, `codeguardian audit verify .`).
- Local AI tiers Lite/Standard/Pro + Enterprise endpoint; pinned llama.cpp,
  SHA-256 verified resumable downloads; Anthropic/OpenAI opt-in only.
- Review public repo by URL (shallow temp clone); SARIF/Sonar import.
- CI: `scan --fail/--json/--baseline/--write-baseline/--sarif/--report`.
- Optional Docker test sandbox; checksum-verified `codeguardian update`.
- Standalone Windows/Linux/macOS ZIPs; Linux Cosign-signed, provenance attestations.
### Changed
- Review URL carries per-launch token; token no longer embedded in page.
- Loopback/link-local/non-canonical repo URLs refused.
### Known limits
- Windows not yet Authenticode-signed; macOS not signed/notarized.
- Taint does not cross functions/files; not a full SAST replacement.
