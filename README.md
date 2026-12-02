# CodeGuardian — AI code review with executable evidence

[![CI](https://github.com/medinafdzz/CodeGuardian/actions/workflows/codeguardian-quality-gates.yml/badge.svg)](https://github.com/medinafdzz/CodeGuardian/actions/workflows/codeguardian-quality-gates.yml)
[![1st Prize Cátedra INDRA](https://img.shields.io/badge/1st_Prize-C%C3%A1tedra_INDRA_UniOvi_2025--2026-b63723)](https://www.funiovi.org/empresas/noticias/-/asset_publisher/wBPvnuGZI84p/content/catedra-ind-8)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-17292d)
[![License: MIT](https://img.shields.io/badge/license-MIT-45544d)](LICENSE)

**Local-first review with executable evidence.** CodeGuardian scans a Git revision using bundled offline OpenGrep rules, proposes bounded corrections and checks candidates against a clean baseline in isolated Docker workers where tests are supported. OpenGrep is the default; an existing SonarQube server is optional. No CodeGuardian account or SonarQube token is required for a local review. Passing available tests does not prove semantic correctness.

![CodeGuardian showcase — evidence-first AI code review](showcase/hero.svg)

> **Recognition:** Originated as a BSc Thesis in Computer Engineering at the University of Oviedo and awarded **1st Prize in the Cátedra INDRA Awards (2025–2026)** with a score of **9.82 / 10** (highest among 22 BSc & MSc submissions) — [official resolution](https://www.funiovi.org/empresas/noticias/-/asset_publisher/wBPvnuGZI84p/content/catedra-ind-8).

- **Local-first & fail-closed:** Runs offline OpenGrep rules and local Ollama models by default; never edits your working tree, never creates PRs or merges automatically, and requires explicit consent before any external transfer or download.
- **Credential-free Docker proof:** A separate verifier (`codeguardian-verify`) compiles and tests each candidate against a clean baseline in a non-root, read-only, network-disabled container.
- **Audited on Apache Commons Compress 1.28.0:** Independently verified a real model patch across **4,132 JUnit tests (0 failures, 0 errors)** alongside recorded negative cases where invalid AI edits were explicitly rejected.

## Get started: one application, one review button

Install with Python 3.11+ and launch the local developer app:

```bash
python -m pip install ./codeguardian-core
codeguardian-app
```

The app opens automatically at **127.0.0.1**. Select your Git repository and press **Run review**. It reviews the committed **HEAD** in a separate local checkout. **Staged edits, unstaged edits, untracked files and ignored files are excluded**; none is overwritten. Commit changes you want reviewed before launching a run. OpenGrep is the default scanner; an existing SonarQube server can be selected under Advanced settings.

**Prerequisites:** Python 3.11+, Git and a repository with at least one commit. OpenGrep's **rules** ship with the package; its **executable** must already be installed or explicitly approved for a one-time official-release download with SHA-256 verification. No scanner or model download occurs silently. For AI proposals, install/start [Ollama](https://ollama.com/download); CodeGuardian recommends a local coding model based on available RAM/NVIDIA VRAM and asks for consent before downloading it. Built-in safe formatting fixes can work without a model, but the local scan still needs OpenGrep. OpenAI is an optional external provider requiring explicit source-transfer consent. Automatic test verification additionally needs Docker, a trusted local image and offline dependencies; without them it reports **NOT_RUN**. See [developer quickstart](docs/developer-quickstart.md).

**Language scope:** local findings and bounded source proposals currently target **Python (`.py`) and Java (`.java`)**. Python changes receive syntax/signature checks; Java method checks are conservative and do not replace compilation. Automated proof supports Maven projects with a root `pom.xml` and Python projects with tracked `tests/` discoverable by standard-library `unittest`. `pytest`-only suites, other build systems and other languages are not automatically verified. Docker evidence is conditional on a successful baseline; **NOT_RUN** or **NOT_VERIFIED** must not be treated as a passing test result.

Reports are saved locally to `~/.codeguardian/runs/`; original code is unchanged and automatic merging/deployment is disabled.

The original CodeGuardian software is available under the [MIT License](LICENSE); third-party example source and archived evidence retain their respective upstream rights and terms.

### Interactive product showcase

The separate [CodeGuardian showcase](showcase/) is a public-facing, read-only evidence explorer for recruiters and developers with genuine archived Apache Commons Compress runs. **Use `codeguardian-app` to review your own repositories.**

Serve the repository root explicitly, from any working directory:

```bash
python -m http.server 8000 --bind 127.0.0.1 --directory /path/to/CodeGuardian
```

On Windows, `scripts/serve-showcase.ps1` resolves the repository path automatically. Open **http://127.0.0.1:8000/showcase/**. No frontend dependencies or API keys are required for the viewer. The showcase displays archived results; it does not run models, builds or tests. See [showcase setup and limitations](showcase/README.md) and [the full Apache evidence](examples/apache-commons-compress/README.md).

CodeGuardian connects **OpenGrep (or optional SonarQube) → pinned Git checkout → deterministic fix / AI →
bounded line/function proposal → auditable JSON → isolated compilation/tests**.
The reviewer never executes target code; its separately invoked verifier uses
temporary tracked-file copies in restricted Docker workers. Neither component
edits the original checkout, creates PRs, merges or authorizes deployment.

## Scripted review (local, no token)

```bash
python -m pip install ./codeguardian-core
codeguardian --repository /repo/project --output /secure/review.json \
  --scanner opengrep --max-issues 3
```

First-time optional downloads are explicit: `--install-scanner` and `--install-model` (with Ollama already running). For an existing SonarQube deployment, use `--scanner sonar --project your-key --sonar-url https://sonar.example.org --sonar-hosts sonar.example.org`, and set `SONAR_TOKEN` when needed. SonarQube is never needed with `--scanner opengrep`. Direct CLI review rejects **tracked-file modifications**; for reproducibility, start from a completely clean checkout. `codeguardian-app` snapshots committed HEAD even when the original working tree is dirty.

Exit codes: 0=review complete without
rejections, 2=some candidates rejected, 3=fail-closed error. Exit 0 does not
mean tested or approved. OpenAI needs explicit `--allow-external-code` plus
`OPENAI_API_KEY` after authorizing proprietary source transfer.

## Verify proposals in isolated Docker (rc3)

Install the same Python package on a **trusted host with a local Docker daemon**,
and run the verification entrypoint separately, **without Sonar/OpenAI tokens**:

```bash
codeguardian-verify --repository /repo/project --report /secure/review.json \
  --output /secure/proof.json --language java \
  --image maven:3.9-eclipse-temurin-21 --maven-cache-volume my-curated-maven-cache
```

For Python projects that use standard-library `unittest` under a tracked
`tests/` directory, use `--language python --image python:3.11-slim-bookworm`
(and omit the Maven cache option). Python dependencies must already exist in
the selected trusted image. A specialized image is required for projects using
`pytest` or frameworks not available in the default image.

The verifier requires all the following:

- A clean Git checkout with the same full SHA as the original review; report
  scope, original bytes, source SHA, replacement SHA and unified diff are
  recomputed and checked **before Docker starts**.
- A **locally installed, trusted build image** (resolved to its immutable
  SHA-256 ID; Docker pulls and remote Docker contexts are disabled). Choose an image with the correct
  language, JDK and build/test toolchain.
- **Offline dependencies preseeded** into the image, or for Maven an explicitly
  curated Docker volume containing only the repository artifact cache
  (not `settings.xml`, tokens or other credentials). No network is enabled in
  the worker. Missing dependencies block verification, not silently download.
- A real, passing **baseline** compile and test run before any candidate,
  followed by independent compile/test runs for each suggestion. A successful
  command with zero executed tests is **not** accepted. Candidate runs must
  not reduce the baseline test count or increase the number of skipped tests.

The verifier enforces non-root UID 10001, a read-only container root,
no network, dropped capabilities, no new privileges, PID/CPU/memory/time
limits and a private writable copy of tracked files. The original Git tree and
the Docker socket are **never mounted into the worker**. The host-side verifier
needs Docker permissions; do not run the supervisor in a privileged CI job
that also holds production secrets. Docker isolation is not a substitute for
VM-grade isolation when processing hostile third-party repositories.

The JSON proof records image identity, baseline status, per-candidate outcomes,
test counts, and bounded logs alongside the proof. Exit codes:
`0=all candidates passed real tests`, `2=not validated`,
`3=invalid input/environment failure before a proof`. These verdicts
document compatibility with available tests, **not semantic correctness**.
Automatic merging and deployment remain disabled.
CodeGuardian pins its own review to Git HEAD and the verifier enforces that
same SHA; it does **not yet** prove that a live SonarQube analysis was produced
from that exact revision. Your CI must enforce that relationship before
accepting remediation proposals from a live scan.

### Multiline and whole-function review (rc2+)

`--scope auto` (default) sends the smallest enclosing Python function or
recognizable Java method/constructor to the model, **including its complete
body**, when it fits the bounded budget (up to 180 lines / 16,000 characters).
For ambiguous or oversized functions, `auto` falls back to a single-line
proposal. Choose `--scope function` to **reject** those cases instead, or
`--scope line` for the original fast, one-line behavior.

The source file, Git commit, original Sonar line, and function interval are
determined by CodeGuardian, never the model. The JSON includes `scope_kind`,
`start_line`, `end_line`, complete original/replacement code, and a unified
diff. For Python, the patched file must parse and keep the function's name,
arguments and return annotation. For Java, method signature and boundaries
are preserved by conservative lexical checks; **Java compilation and
functional tests require the separate verifier**. Proposals can still be
semantically wrong despite passing static validation. No source files are
changed, and no automatic PR/merge/deployment is authorized.

## Architecture

```text
OpenGrep rules (default) or optional SonarQube + committed Git HEAD
                             |
                   isolated review checkout
                             |
                 bounded proposal + JSON diff
                             |
                 credential-free verifier
                             |
                 offline Docker baseline + tests
                             |
                   JSON proof + human approval
```

The local application orchestrates separate review and verifier processes,
with no database, remote account or embedded Jenkins/Bitbucket/MCP service.
The reviewer does not require Docker access; Docker is only used for optional
isolated test verification. The separate public showcase displays archived
evidence and does not run user code.

## End-to-end on a real project

Apache Commons Compress 1.28.0, pinned Git SHA
`852d9c23b94127feafc1649d9c7f13d4df338845`:

```bash
python examples/apache-commons-compress/demo.py verify
python examples/apache-commons-compress/demo.py scan --apache-repo /repo/commons-compress --out /tmp/review.json
python examples/apache-commons-compress/demo.py prove --apache-repo /repo/commons-compress --results /tmp/review.json --out /tmp/proof
```

`verify` checks genuine archived Jenkins/Sonar/Ollama evidence offline;
`scan` runs new inference on a *historical* Sonar issue, not a new scan.
`prove` tests disposable clones using Maven/JUnit; run it only in a separate,
credential-free build worker. See [the full Apache proof](examples/apache-commons-compress/README.md).
For new production-style verification, use `codeguardian-verify` rather than
`demo.py prove`. The latter is a historical E2E demonstration and does not
enforce the new Docker worker isolation.

| Recorded result | Benefit / limit |
| --- | --- |
| **New rc3 isolated verifier (17 November 2026):** Apache original and historical #5 model patch compiled independently in credential-free, offline Docker; both ran **4,132 JUnit tests, 0 failures, 0 errors, 30 skipped** | New end-to-end validation of the commercial verifier; evidence in `examples/apache-commons-compress/evidence/rc3-isolated/`. This reuses a real historical model proposal; **not** new inference or proof of autonomous correctness |
| Jenkins #5: 501 real issues, 398 Java; one `java:S9354` proposal compiled, original SHA restored | Real traceable, reversible review; JUnit was not run |
| Independent post-Jenkins #5 proof of the same model patch: Maven compiled; **4,132 JUnit tests run, 0 failures/errors, 29 skipped**; original restored | Real positive full-suite example; performed later, outside Jenkins #5; no automatic merge |
| Jenkins #7: 35/398 attempted; six suggestions accepted, four compiled, two failed | Compilation identifies some invalid proposals |
| Later JUnit: three compiling patches failed, fourth had no matching test; baseline 93 JUnit passed | Compilation alone is not correctness; tests prevent regressions |
| Fresh separate Ollama inference on the real `java:S9354` finding proposed `Integer::compare`; Maven compile failed | Real negative case demonstrates blocking of invalid generated edits |

Demonstrated: bounded source review, a successful independent full-suite
validation, traceability, reversible proposals and explicit rejection.
**Not demonstrated**: automatic correct
fixes, ROI, time savings or production-hosted tenancy. External rollout
requires RBAC, isolated CI, secrets protection, dependency locks, staging,
recovery and independent security review. Old academic artifacts remain in
Git history, not in this commercial source tree.
