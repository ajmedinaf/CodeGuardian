# Next block: VS Code extension and landing page

Not built in the launch block; scope agreed so it can start without
re-deciding.

## VS Code extension (minimum useful version)

- TypeScript extension that shells out to the installed `codeguardian`
  binary (no reimplementation of rules in the editor).
- Diagnostics from `codeguardian scan --json` on save, mapped to the
  Problems panel with rule id and severity.
- Command "CodeGuardian: Review workspace" that launches the local
  browser UI for accept/reject; the editor never applies a patch itself.
- Baseline awareness: only new findings become diagnostics when a
  `.codeguardian-baseline.json` exists.
- Publish to the VS Code Marketplace under the maintainer account
  (needs the user's publisher identity).

## Landing page

- One static page: what it is, 40-second demo video, download buttons
  per platform (Linux/Windows signed, macOS unsigned for now), the
  local-AI tiers table, pricing placeholder, and the code signing
  policy link.
- No analytics that collect code or findings; page-view counts only,
  or none.
- Hosted from the repository (GitHub Pages) until a custom domain is
  chosen by the user.
