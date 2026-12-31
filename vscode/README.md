# CodeGuardian for VS Code

Local code-review findings in the Problems panel, powered by the
[CodeGuardian CLI](https://github.com/ajmedinaf/CodeGuardian). The extension
is a thin shell: it runs `codeguardian scan --json`, publishes the findings
as diagnostics, and never re-implements rules, never sends code anywhere,
and never applies a patch itself. Accept/reject happens in CodeGuardian's
local browser review UI.

## Requirements

The `codeguardian` CLI installed and on your `PATH` (or point the
`codeguardian.command` setting at it, e.g. `python -m codeguardian` or a
full path). On Windows, if the CLI is a `.cmd` shim that fails to launch,
set `codeguardian.command` to the full path of the executable: the
extension runs the command without a shell.

## What it does

- **CodeGuardian: Scan workspace** — runs `codeguardian scan <root> --json`
  for each workspace folder and publishes diagnostics: severity maps
  `high → Error`, `medium → Warning`, `low → Information`; the rule id is
  the diagnostic code (linked if a future CLI provides a help URL); the
  message is the finding title plus its explanation. The CLI reports no
  column, so the whole trimmed line is underlined when the file is open.
- **Scan on save** (default on, `codeguardian.scanOnSave`) — re-scans,
  debounced, after saving a file in the workspace.
- **Baseline-aware** — when `.codeguardian-baseline.json` exists in a
  workspace root (and `codeguardian.useBaseline` is on, the default), the
  scan passes `--baseline` and the CLI itself filters out known findings:
  only new findings become diagnostics, and the status-bar tooltip shows
  the new/known/resolved counts. Without a baseline file, every finding is
  shown. Create one with `codeguardian scan . --write-baseline`.
- **CodeGuardian: Open HTML report** — runs the scan with
  `--report <codeguardian.reportPath>` (default `codeguardian-report.html`
  in the first workspace root), refreshes diagnostics from the same run,
  and opens the report in your browser. Note: the CLI writes the report
  from the full, unfiltered state even in baseline mode, while the
  diagnostics show only new findings.
- **CodeGuardian: Review workspace** — checks the CLI runs
  (`codeguardian --version`) first, then launches the local browser
  review UI in a terminal (`codeguardian <root>`; Ctrl+C stops it). If
  the CLI is missing or broken you get an actionable error instead of a
  dead terminal.
- **CodeGuardian: Clear diagnostics**.
- **Menus** — right-click a folder in the Explorer for Scan / Review /
  Open HTML report on that folder; right-click in the editor for Scan /
  Review on the file's folder. A single-folder scan replaces only that
  folder's diagnostics.
- **If the CLI is missing** — the error shows the concrete install
  command (`git clone https://github.com/ajmedinaf/CodeGuardian &&
  python -m pip install ./CodeGuardian`, with a copy button) and a
  shortcut to the `codeguardian.command` setting. Other launch failures
  (not executable, Windows `.cmd` shim, wrong path…) get their own hint.
  Save-triggered scans warn only once per session; the status bar keeps
  showing the warning state and a manual scan always reports.
- **Status bar** — shield icon with the current finding count; click to
  re-scan. The tooltip breaks the count down by severity and baseline.

## Settings

| Setting | Default | Meaning |
|---|---|---|
| `codeguardian.command` | `codeguardian` | CLI command; may include arguments or be a full path. |
| `codeguardian.scanOnSave` | `true` | Re-scan on save (debounced). |
| `codeguardian.useBaseline` | `true` | Pass `--baseline` when `.codeguardian-baseline.json` exists. |
| `codeguardian.reportPath` | `codeguardian-report.html` | HTML report location (relative to first root, or absolute). |
| `codeguardian.scanArgs` | `[]` | Extra arguments appended to every `scan`, e.g. `["--findings", "results.sarif"]`. |

## Development

```sh
cd vscode
npm install
npm test          # compiles, then node --test on the pure parsing helpers
npm run compile   # tsc -> out/
```

Press F5 in VS Code (with this folder open) to run it in an Extension
Development Host. `src/parse.ts` holds all CLI-output parsing and the pure
decisions (baseline on/off, spawn-error advice, menu target root) and has
no `vscode` import, so its tests run under plain Node; `src/extension.ts`
is the only file touching the VS Code API.

Activation is lazy: the extension loads when a workspace containing files
is open (`workspaceContains:**/*`, so scan-on-save works there) or when one
of its commands runs — not on every VS Code start. `images/icon.png` is
the 128×128 Marketplace icon (source: `images/icon.svg`).

## Publishing checklist (not done yet)

This extension has **not** been published. `package.json` carries the
placeholder publisher `codeguardian-placeholder`; a `.vsix` built with it
installs locally but cannot be published. Before publishing, the
maintainer must:

1. **Publisher identity** — create a publisher at
   <https://marketplace.visualstudio.com/manage> (needs a Microsoft/Azure
   DevOps account) and replace `"publisher": "codeguardian-placeholder"`
   in `package.json` with that publisher id. Check the extension name
   `codeguardian` is available under it.
2. **Personal Access Token** — create an Azure DevOps PAT with the
   *Marketplace → Publish* scope for the publisher's organization, then
   `npx vsce login <publisher-id>` (the token is stored by vsce, never
   commit it).
3. **Package and publish** — from this folder:
   `npm install && npx vsce package` to build/inspect the `.vsix`
   (a locally built `.vsix` installs via *Extensions: Install from
   VSIX…* for testing), then
   `npx vsce publish` (or upload the `.vsix` in the Marketplace manage
   page). `vscode:prepublish` compiles TypeScript automatically;
   `.vscodeignore` keeps sources and `node_modules` out of the package.
4. **Listing polish** — screenshots/GIF of the Problems panel, and verify
   the README renders on the Marketplace (relative links to files outside
   this folder will not resolve there).
