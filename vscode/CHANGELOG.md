# Changelog

## 0.1.0 (unreleased)

- Initial version: scan workspace command and scan-on-save publishing
  `codeguardian scan --json` findings as diagnostics, baseline awareness
  via `--baseline`, HTML report command, local review UI launcher, and a
  status-bar finding count. Not yet published to the Marketplace (see the
  publishing checklist in README.md).
- Explorer/editor context menus (scan/review/report on the picked folder),
  128x128 icon, lazier activation (`workspaceContains`), actionable CLI
  launch errors (ENOENT shows the install command; save-triggered scans
  warn once per session), and the review command verifies the CLI runs
  before opening its terminal.
