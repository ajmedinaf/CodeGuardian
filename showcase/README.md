# CodeGuardian interactive technical showcase

## Open it

The entire page, including the responsive design, component explorer, animated walkthrough, code comparison, and evidence import, lives in index.html. It uses no frontend build step, third-party JavaScript, remote fonts or external CSS.

Recommended local launch from the repository root (Python 3):

    python -m http.server 8000

Open http://localhost:8000/showcase/ in a browser.

Directly opening index.html using a file URL works for navigation and all interactive content. A file URL cannot automatically fetch JSON artifacts from the repository in most browsers; use the **Import JSON** control for those.

## Interactions

- **Architecture**: every labeled component is a real button. Selecting one updates a live-region description. The model adapter is explicitly located inside the agent boundary.
- **Workflow**: select six steps, go backward or forward, or start and stop autoplay. The sample trace is a scripted technical illustration, not a log of a live provider.
- **Code comparison**: switch among a validated human-authored scenario on pinned Apache Java source, an actual mocked local-preview unit-test fixture and an illustrative Python example. A **separate model-generated before/after panel** fetches its own execution artifact, showing the precise model-written code, manually supplied diagnostic, prompt transcript, acceptance checks, unchanged upstream commit, CPU runtime and actual provider token usage. Preview acceptance/undo on the original case card changes only display state.
- **Evidence**: the page attempts to fetch generated JSON from the checked-in evidence locations. Importing JSON also works offline. Unknown or absent measurements display an em dash; the UI never invents metrics. Values and model identities are inserted as text, not HTML.
- **Independent Ollama inference**: if the separate inference JSON exists, a live-model panel shows the recorded provider, model, schema validation, token breakdown, end-to-end wall time and parsed issue count. The token card then draws **only** from this independent, completed model run. Cache hits remain labeled as measurements of the real cache with a deterministic **stub**, unrelated to the live model run.

The page attempts these automatic paths relative to showcase/:

    ../docs/showcase/quality/report.json
    ../docs/showcase/evidence/demo-results.json
    ../docs/showcase/evidence.json
    ../docs/showcase/verification/evidence.json
    ./evidence.json

Optional independent model record:

    ../docs/showcase/evidence/ollama-inference.json

Independent model-generated proposal record:

    ../docs/showcase/evidence/ollama-proposal.json

The evidence loader accepts the CodeGuardian results export schema (schema_version 1.0, tool CodeGuardian, suggestions array), along with explicitly named QA summary and measurement fields such as summary.passed, cache.second_batch_cache_hits and analysis_metrics.total_tokens. The target-source evidence is additionally fetched from ../docs/showcase/evidence/demo-summary.json. It does **not** consider every successfully imported file to be verified: the figures are artifact-reported, and provenance remains visible.

The recorded local adapter invocation in ollama-inference.json reports model **qwen2.5-coder:3b**, **4.273 s** wall time, **435 prompt + 8 completion = 443 tokens** and **0 issues** parsed against codeguardian.models.IssueBatchDecision. The API response was an empty issues list. The upstream Java source remains byte-for-byte unchanged. This run demonstrates actual inference through codeguardian.llm.generate_review; it does not provide an AI-generated fix or assert model defect-detection accuracy.

The *separate* ollama-proposal.json documents a single **CPU-based local Ollama call** through the same production adapter, taking **14.290 s** and reporting **548 prompt + 198 completion = 746 tokens**. The model generated the replacement:

    throw new IOException("The stream is closed in the ZIP archive context");

for the actual Apache Commons Compress **ZipArchiveInputStream.java:473** original:

    throw new IOException("The stream is closed");

Production CodeGuardian normalization/filter/validation accepted **1/1** candidate against the real, unchanged upstream source. The diagnostic and narrow instructions were **manually authored for this demonstration**. This does **not** show automatic defect discovery or a SonarQube finding, and validation does not prove compilation, behavioral equivalence or production suitability. The full controlled prompt and raw before/after statements can be inspected in the case-study panel and the linked JSON. The page verifies the evidence structure and matches the model response to the accepted export before displaying the claim; it does not run the model a second time.

The cache measurement in quality/report.json uses a **deterministic model stub**, so it cannot be interpreted as LLM performance, cost savings or a production cache hit. The **separate human-authored** change in demo-results.json was also accepted by real CodeGuardian validation logic, but was not proposed by the model. The existing "validated scenario" dashboard card specifically counts that human-authored scenario; the independent **model-generated** 1/1 accepted candidate appears in the case-study panel. SonarQube, Jenkins, Bitbucket publication and Java compilation are not substantiated by these artifacts.

Where an artifact is absent or lacks a metric, the card remains blank. Unit tests with mocked providers are not treated as a real-world integration demonstration.

## Claims and proof

The architecture is grounded in the agent's source code, documented under docs/showcase/architecture. The original three-way case comparison remains intact, including docs/showcase/evidence/demo-summary.json and demo-results.json with a human-authored patch and codeguardian-core/tests/componente/test_local_preview.py with a mocked model response. Its independent sibling panel shows an actual Ollama-generated candidate from a constrained manually supplied diagnostic. None of these exercises establishes real-world defect-detection quality or semantic equivalence.

The real-world demonstration recipe uses an external Apache Commons Compress repository and services configured separately. Running the website does not trigger Jenkins, SonarQube, Bitbucket, a model call or any source-code modification.

## Verifying the website

Run the static contract check (only Python standard library):

    python showcase/verify_site.py

The check covers semantic structure, local references, required interactions, no external dependencies and provenance labels. Manual visual checks are recommended at desktop and 390px mobile viewports. Capture actual screenshots only; see docs/showcase/screenshots/README.md.

For reproducible genuine browser captures and interaction checks (Chrome/Edge + Node.js 22+):

    node showcase/capture_screenshots.mjs

The automation serves the repository locally, opens one isolated headless browser session, checks interactive behavior and fetched evidence, captures screenshots and writes a provenance manifest.

## Publishing

This is a static website. GitHub Pages or any static host can serve index.html. If deploying only the showcase directory, documentation links pointing into the repository should be adapted to their publicly hosted repository URLs. Deploying the full repository tree unchanged allows those local paths to work.
