# CodeGuardian

**Production status:** CodeGuardian now offers a fail-closed **review-only**
runtime mode, HTTPS/hostname allowlists, a Docker-independent SonarQube REST
reader, atomic evidence export and an independent functional-verification
gate. **Autonomous repair and public production rollout remain NO-GO** until
worker isolation, authenticated review, functional validation and external
staging are verified. See [production readiness](docs/production/README.md)
for the current blockers and operating procedure.

## Real Jenkins + SonarQube execution on Apache Commons Compress

**Update (17 November 2026):** The current pipeline no longer restricts AI
review to one issue. Jenkins **#7 UNSTABLE** queued all **398 real Java
findings**, attempted **35** model reviews (28 completed, 7 failed), and
accepted **6** proposals. Maven compiled **4** and rejected **2**. A separate
post-build regression audit then found that **3 of the 4 compiling proposals
failed existing JUnit tests**; the fourth had no matching focused test class.
The restored upstream passed **93 baseline JUnit tests**, and no original
Apache source was retained as modified. None of these six patches is claimed
as a functionally proven fix. The remaining 363 findings are queued for
progressive review. See the [real pipeline evidence and post-build audit](docs/realworld-demo/local-e2e/README.md)
and the [two-column paper for Jenkins #7](docs/realworld-demo/local-e2e/CodeGuardian_IEEE_Analisis_Multiple_Jenkins_SonarQube_7.pdf).

**Historical initial end-to-end proof (Jenkins #5):**
**A full local Jenkins CI pipeline has now finished SUCCESS (build #5).**
The pinned Apache Commons Compress 1.28.0 source was compiled with Maven,
analyzed by SonarQube 26.11, and queried through the actual issues/search API.
**501 SonarQube findings were reported, including 398 in production Java.**

One explicitly selected real issue, rule **java:S9354** on
**ClassBands.java:845** (integer comparator overflow), was passed to the
production CodeGuardian agent and the local Qwen2.5-Coder 3B model.
CodeGuardian accepted one actual model-generated proposal to replace the
subtraction comparator with **Integer.compare**. The resulting patch was
applied temporarily, Maven **test-compile passed**, and CodeGuardian
restored the original source with matching SHA-256.

This was **one reviewed issue out of 398 exported Java findings**, not
398 automatically reviewed or corrected. Unit tests were not executed and
behavioral equivalence is not established. All original Sonar API records,
Jenkins build metadata, Maven compiler output, CodeGuardian JSON and HTML,
the verified diff and an **IEEE-style two-column scientific paper** are
available in the [real executed pipeline evidence](docs/realworld-demo/local-e2e/README.md).
Unlike the earlier controlled showcase, this case uses a **genuine
SonarQube-detected finding**.

CodeGuardian is an AI-assisted code review prototype developed as a Final Degree Project. It connects static analysis, CI automation, model-backed proposal generation and controlled developer review in one reproducible workflow.

## Technical Showcase — verified demonstration

The **[CodeGuardian Technical Showcase](docs/showcase/README.md)** is a locally reproducible, evidence-led product demonstration prepared for technical publishing and LinkedIn. It includes an [interactive product website](showcase/index.html), [eight-page carousel PDF](docs/showcase/media/CodeGuardian_LinkedIn_Carousel.pdf), [36-second captioned film](docs/showcase/media/CodeGuardian_Technical_Showcase_36s.mp4), [real-browser screenshots](docs/showcase/screenshots/README.md), [controlled Apache Commons Compress validation report](docs/showcase/evidence/demo-report.html), and [SHA-256 evidence manifest](docs/showcase/manifest.json).

Recorded checks: **9/9** safety/apply/undo/cache-contract cases on CodeGuardian's production code; **4/4** validation scenarios on the unmodified, pinned Apache Commons Compress 1.28.0 source; plus **real offline Ollama inference** (Qwen2.5-Coder 3B, CPU). A conservative model call returned a valid empty issue list in 4.273 s; a separate **human-authored diagnostic** prompted a **model-generated** Java message edit that passed CodeGuardian's source applicability and schema validation (one accepted proposal, 14.290 s). These results do **not** imply a SonarQube-detected bug, verified Java compilation, production CI run, or semantic equivalence.

Reproduce the showcase in Windows PowerShell:

```powershell
.\scripts\run_showcase.ps1
```

Everything is prepared without OpenAI API credentials. External Jenkins/Bitbucket integrations are documented, but a complete cloud CI demonstration is **not** claimed without an actual run.

The project explores how a language model can help interpret static-analysis findings without removing the developer from the decision loop. CodeGuardian prepares the relevant source context, requests structured correction proposals, checks whether each proposal still applies to the current code and publishes only reviewable results. It is an academic prototype, not a production service or a guarantee of semantic correctness.

## What is demonstrated

- An end-to-end academic workflow from pull-request analysis to reviewable suggestions.
- Structured outputs that can be exported as `codeguardian-results.json`.
- Batching and caching to keep model calls controlled and observable, with selectable OpenAI and local Ollama backends.
- Applicability checks that prevent a proposal from being applied to changed source.
- Python syntax validation and optional Maven compilation when a project provides a `pom.xml`.
- A human review step through the local CLI and VS Code extension before changes are applied.
- Execution metrics for findings, proposals, discarded suggestions, cache activity and token usage.

The implementation currently contains adapters for a pull-request provider, CI pipeline and static-analysis service. Provider and model credentials are supplied through the environment; the workflow is designed so that those integrations can be replaced without changing the review contract.

## Project structure

The project has two CodeGuardian components and a separately managed, external demonstration target:

| Directory | Responsibility |
| --- | --- |
| [`codeguardian-core`](codeguardian-core/) | Python agent, validation logic, source-control synchronization, result export, CLI and VS Code extension |
| [`codeguardian-infra`](codeguardian-infra/) | Docker-based local environment with CI, static analysis and observability services |
| [`docs/realworld-demo`](docs/realworld-demo/) | Preparation script, CI template and provenance of the external Apache Commons Compress demo |

The original CodeGuardian repository histories are preserved in this unified repository. Apache Commons Compress is fetched from its upstream and imported into a separate Bitbucket repository; its source is not vendored here.

## How it works

1. A pull request starts the configured CI pipeline.
2. The pipeline checks out the source and identifies the project type.
3. The static-analysis service reports code-quality findings.
4. The CodeGuardian agent reads the pipeline contract and normalizes the findings.
5. Related findings are grouped and the affected source context is located.
6. The configured language-model adapter (OpenAI or local Ollama) receives bounded context and returns structured proposals.
7. CodeGuardian checks that each proposal still matches the current source and validates the generated replacement.
8. Valid suggestions are exported and synchronized as review comments through the configured source-control adapter.
9. The developer reviews, accepts or discards suggestions locally through the CLI or VS Code extension.
10. Execution metrics are exposed to the local observability stack.

The developer remains responsible for the final decision. The system does not claim that a generated proposal is correct merely because it passes syntax or applicability checks.

## Architecture

The agent groups context preparation, the selectable LLM adapter, proposal validation and review synchronization. OpenAI or local Ollama is called through that adapter; the agent controls the entire process.

```mermaid
flowchart LR
  PR["Pull request"] --> J["Jenkins"]
  J --> SQ["SonarQube"]
  J --> D["Diff y metadatos"]
  subgraph A["CodeGuardian agent"]
    N["Leer hallazgos y contexto"] --> B["Agrupar funciones"]
    B --> L["Adaptador LLM"]
    L --> V["Propuestas estructuradas y validación"]
    O["Optimización opcional"] --> L
  end
  SQ --> N
  D --> O
  API["OpenAI API / Ollama local"] <--> L
  V --> BB["Comentarios Bitbucket"]
  V --> R["JSON e informe HTML"]
  V --> M["Pushgateway / Grafana"]
  BB --> H["Revisión humana"]
  R --> H
  classDef agent fill:#DAF8F0,stroke:#0D9488,color:#134E4A
  classDef source fill:#DBEAFE,stroke:#2563EB,color:#1E3A8A
  classDef output fill:#F3E8FF,stroke:#7C3AED,color:#4C1D95
  class N,B,L,V,O agent
  class PR,J,SQ,D,API source
  class BB,R,M,H output
```

The [full editable architecture](docs/architecture-codeguardian.mmd) includes the source-control, developer-feedback and observability paths.

## Main components

### CodeGuardian Core

The core agent is the orchestration layer. It reads the CI pull-request contract, obtains static-analysis findings, prepares bounded source context, validates generated replacements and synchronizes review comments through the configured adapter.

It also provides:

- issue normalization and deduplication;
- scope detection and batching by function or method;
- Python syntax validation;
- optional Maven compilation validation when a `pom.xml` is present;
- optional optimization review for changed scopes;
- incremental comment synchronization;
- export of validated suggestions and execution metrics.

### CI and static analysis

The local infrastructure includes a CI service, a static-analysis service and an observability stack. Their job is to provide repeatable inputs and execution data; CodeGuardian keeps proposal generation and validation in the core agent.

### VS Code extension and CLI

The extension provides the local review interface. The CLI performs file-level operations: listing suggestions, checking whether the original code still matches the current file and applying selected replacements.

Applications are recorded as local transactions so that Undo can restore the previous file state, including related edits captured by the transaction mechanism.

### Observability

The infrastructure exports metrics such as analysis latency, token usage, cache activity, static-analysis findings, generated and discarded suggestions and comment-synchronization results. The included dashboards are intended for local demonstration and diagnosis.

## Running the demonstration

The demonstration uses [Apache Commons Compress 1.28.0](https://github.com/apache/commons-compress), pinned to a published release commit and imported into a separate Bitbucket repository. See the [preparation guide](docs/realworld-demo/README.md) and [end-to-end instructions](codeguardian-infra/docs/end-to-end-demo.md).

Start the documented environment with:

```bash
cd codeguardian-infra
docker compose up -d --build
```

The example services are exposed locally on the ports described in the infrastructure documentation. The target is an independent Bitbucket mirror of Apache Commons Compress: Jenkins compiles Java, invokes SonarQube and runs CodeGuardian against a real pull request. SonarQube Community scans the checked-out sources without commercial PR-specific analysis.

External credentials and running services are required for the full integration path. For a local proposal preview from an exported SonarQube issues JSON, the agent also supports `--sonar-json <export.json> --preview-output codeguardian-results.json`. Set `CODEGUARDIAN_LLM_PROVIDER=ollama` to use a local Ollama model without OpenAI API credits. The preview also creates a self-contained `codeguardian-report.html` with filtering and side-by-side code comparisons. Existing exports can be rendered with `--render-results codeguardian-results.json` without making a model call. Run `codeguardian-core/agent.py` by its actual path **from the target checkout**, so the referenced Java source files can be resolved. A local preview does not publish Bitbucket comments or demonstrate the complete CI integration. See [the local AI guide](docs/LOCAL_AI.md).

## Configuration

Credentials must be configured in the CI environment or supplied through environment variables. Keep secrets outside the repository. The exact variable names, pipeline contract and adapter settings are documented in [`codeguardian-core/README.md`](codeguardian-core/README.md) and [`codeguardian-infra/README.md`](codeguardian-infra/README.md).

Typical configuration concerns include:

- the static-analysis service and project key;
- the language-model adapter and its API credential;
- the pull-request/source-control adapter;
- CI credentials and comment permissions;
- metrics and observability endpoints.

## Validation and tests

The core repository contains automated unit tests for input parsing, issue normalization, patch applicability, syntax and build validation, comment synchronization, performance review, metrics aggregation and static-analysis result parsing.

Run the core tests with:

```bash
cd codeguardian-core
pytest -q
```

The end-to-end demonstration additionally exercises the configured CI, static-analysis, source-control and observability services. Those services require their own local setup and credentials.

## Scope and limitations

- Generated suggestions are proposals; a developer must review the result before applying it.
- Syntax, build and applicability checks are safeguards, not proof of semantic correctness.
- Python replacements receive syntax validation, while Java projects with Maven can be checked with `mvn compile` when the project contains a `pom.xml`.
- Other ecosystems use applicability validation by default rather than compilation or project-test execution.
- Optimization review is optional and does not replace profiling, benchmarks or project tests.
- External-service integration has a documented real-world demonstration recipe; end-to-end verification requires Jenkins, SonarQube, Bitbucket and their configured credentials.
- The repository is an academic prototype and should be evaluated with its documented dependencies, credentials and limits.

## Documentation

- [Core documentation](codeguardian-core/docs/architecture.md)
- [Agent behaviour](codeguardian-core/docs/agent.md)
- [Validation strategy](codeguardian-core/docs/validation.md)
- [Source-control synchronization](codeguardian-core/docs/bitbucket-sync.md)
- [CI pipeline](codeguardian-core/docs/pipeline.md)
- [Metrics](codeguardian-core/docs/metrics.md)
- [VS Code and CLI assistant](codeguardian-core/docs/ide-assistant.md)
- [End-to-end demonstration](codeguardian-infra/docs/end-to-end-demo.md)
- [Real-world demonstration on Apache Commons Compress](docs/realworld-demo/README.md)
- [Run CodeGuardian with local AI (Ollama)](docs/LOCAL_AI.md)
