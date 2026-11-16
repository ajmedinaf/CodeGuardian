# CodeGuardian browser screenshots

Screenshots captured from the actual showcase/index.html served over a local HTTP server, using Chrome DevTools Protocol in one isolated headless Chromium browser. The browser runs the real page JavaScript, retrieves the recorded JSON artifacts and renders the values on screen.

Reproduce from repository root with Node.js 22+ and Chrome/Edge:

    node showcase/capture_screenshots.mjs

The automation exercises the architecture component selector, the walkthrough's fourth step, case-study acceptance/undo preview, preservation of the mocked fixture, independently model-generated replacement with manual diagnostic, QA and local-model evidence loading, mobile menu, and 390px viewport. It detects horizontal overflow and uncaught JavaScript exceptions.

Screenshot subjects:

- hero-desktop.png — 1440×900 hero with illustrative code trace.
- architecture-desktop.png — desktop viewport at interactive architecture.
- architecture-full-desktop.png — complete architecture section; LLM adapter selected inside agent.
- workflow-desktop.png — step 04 of the scripted process.
- case-study-desktop.png — human-authored patch scenario on real source, with acceptance preview undone.
- case-study-full-desktop.png — entire case study including independent model-generated replacement evidence.
- case-proposal-desktop.png — actual model-proposal panel with CodeGuardian validation outcomes.
- case-proposal-full-desktop.png — full desktop capture of the independent model-proposal panel.
- evidence-desktop.png — offline QA, stub cache and actual local Ollama token data read from distinct JSON artifacts.
- evidence-full-desktop.png — complete source provenance section including model wall time, empty issues list and the authored patch scenario.
- hero-mobile.png — true 390×844 mobile device emulation.
- architecture-mobile.png — mobile architecture viewport.
- architecture-full-mobile.png — entire responsive architecture section.
- evidence-full-mobile.png — full mobile evidence view with independent Ollama metrics and provenance.
- case-proposal-mobile.png — actual model-generated before/after panel in narrow viewport.
- case-proposal-full-mobile.png — full mobile panel, including controlled prompt disclosure and source provenance.
- apache-real-report-desktop.png — actual CodeGuardian-generated Apache Commons Compress report in Chrome.
- apache-real-report-full.png — entire report, including pinned commit, four validation outcomes and controlled diff.
- ollama-generated-report-desktop.png — rendered standalone HTML report documenting genuine local model-generated replacement.
- ollama-generated-report-full.png — complete standalone report with exact model response, controlled manual prompt and validated unchanged upstream source.

capture-manifest.json records the exact browser build, capture timestamp, source artifacts, successful interaction checks and generated screenshots. Measurements shown here originate from docs/showcase/quality/report.json and docs/showcase/evidence/*.json, with clearly separated provenance.

These are screenshots of the **showcase interface**, not Jenkins, SonarQube or Bitbucket. Separate records underpin an independent local Ollama invocation that parsed an empty issues list and a second real model-generated candidate **from a manually supplied diagnostic**, accepted 1/1 by production CodeGuardian validation. The latter does not establish automatic bug detection, compilation or semantic correctness. The UI labels the human-authored scenario and deterministic cache stub separately.
