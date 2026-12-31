# Frontend UI notes

The web UI is three static files (`codeguardian/ui/`: `index.html`, `app.js`,
`style.css`), served by `codeguardian/server.py`. No build step, no
dependencies. This note records the decisions behind the current shape.

## Language / i18n

The product is English: README, CLI, HTML report, rule titles and messages,
check labels, AI explanations and server error strings. The landing page
(`site/index.html`) is Spanish marketing. Translating only the UI chrome
would put Spanish buttons around English findings on every screen, so the UI
stays English until the backend strings are catalogued too.

What exists now is the structure, not a translation:

- Every chrome string lives in `STRINGS.en` in `app.js`; code calls
  `t(key, vars)`. Plurals use `Intl.PluralRules`, numbers `Intl.NumberFormat`.
- Static HTML carries English text plus `data-i18n` / `data-i18n-aria-label` /
  `data-i18n-placeholder` attributes, applied on boot, so first paint and
  no-JS fallback match the catalog.
- Not covered, because they come from the backend: finding titles/messages,
  check labels, AI label/explanations, server `error` strings.

Cost of adding Spanish properly: translate ~90 catalog keys (hours), plus a
backend catalog for ~139 rule titles/messages and check/error strings (the
real work, days, and it needs native review), plus locale selection plumbing
(URL/CLI flag). Until then, do not add a half-translated `es` catalog.

## Performance with thousands of findings

Measured in headless Chromium, synthetic state of 10,000 findings / 120 rules
(stubbed `fetch`, same harness before/after):

| Action | Before | After |
| --- | ---: | ---: |
| J/K, 60 presses (sync handler) | ~4,400–5,200 ms | ~120–220 ms |
| J, 400 presses crossing pages | ~37,000–54,000 ms | ~1,300–1,800 ms |
| Search render (incl. 200 ms debounce) | ~530–860 ms | ~225–285 ms |
| Filter click (sync) | ~33–140 ms | ~9–15 ms |
| Row DOM nodes after going deep | grew unbounded (461 at row ~460) | capped at 150 |
| Tab stops | 287 | ~10 |

What changed:

- Filter counts are tallied in **one pass** over the findings. Before, each
  of ~130 filter buttons re-filtered all findings and rebuilt a lowercase
  search string per finding per button (~1.3M string builds per render at
  10k findings), and every J/K press re-rendered the whole sidebar.
- Search text per finding is built once per state load (WeakMap cache);
  the visible-rows array is cached per state+view.
- Selection moves render only the list marker and the detail pane, not the
  sidebar. The list renders a sliding window of at most 150 rows; paging
  buttons move the window explicitly and announce the range. J/K, arrows,
  Home/End and PageUp/PageDown all slide the window with the selection.
- Remaining per-press cost (~3–5 ms at 10k) is the detail re-render and the
  proposal request. That is the next thing to optimise if it ever matters.

## Accessibility

- One tab stop for the findings list (the selected row) and one for the
  filter list; arrows/Home/End move inside, PageUp/PageDown jump 10.
  J/K/A/R/`/` shortcuts unchanged, now listed in the sidebar footer.
- Re-renders preserve keyboard focus on the equivalent control instead of
  dropping it to `<body>` (previously every filter/row click did). After a
  decision made from the detail pane, focus still lands on the panel, never
  on the next Accept button.
- A polite live region announces selection (title, severity, status,
  file:line, position), filter/search result counts, paging range and
  accept/reject/undo outcomes. Errors use an assertive toast. Holding J/K
  announces only where you land.
- Reject is available while a proposal loads; Accept is present but disabled
  until the proposal exists. Decision buttons disable while a decision is in
  flight; the detail pane carries `aria-busy` while loading/deciding.
- Diff line numbers and hunk headers are hidden from screen readers; the
  `+`/`-` signs and code remain, with an added/removed summary in the header.
  Check icons are decorative with a screen-reader word (Passed/Warning/Note).
- Dark and light themes follow `prefers-color-scheme`. Every text/background
  pair in both themes was checked at WCAG AA 4.5:1 or better (muted text is
  the weakest: 5.6:1 dark on the selected row, 6.1:1 light). Severity and
  status read by shape as well as colour; the selected row and active filter
  have non-colour cues. `forced-colors` and `prefers-reduced-motion` are
  handled; coarse pointers get 40px targets.
- Narrow windows: properties panel hides below 1180px, so severity/status/
  confidence/rule move into a meta line in the detail, checks render inline,
  and "reject similar" lives in the detail pane at every width. Below 760px
  the decision bar is fixed at the bottom and scrolls horizontally if needed.

## States

Empty project, all-reviewed, no filter matches (with Clear filters), proposal
loading, proposal error (retry + reject), local-AI activation, and server
unreachable on load (friendly message + retry instead of a raw browser
`TypeError`) are all explicit. A blocked `sessionStorage` no longer crashes
the app before first paint.

## Known limits

- No manual theme toggle; the OS preference decides.
- No screen-reader testing with real NVDA/VoiceOver was done; announcements
  were verified as live-region text in headless Chromium.
- The windowed list means find-in-page only searches the rendered 150 rows;
  use the built-in search for the rest.
