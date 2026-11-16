# CodeGuardian

CodeGuardian is the system developed for the final degree project. Its objective is to combine static analysis, CI/CD automation and AI assistance in the pull request review process.

The system does not use the AI model as the only source of truth. First, SonarQube detects issues in the target repository. After that, the CodeGuardian agent reads those findings, prepares the code context, asks the AI model for possible fixes, validates the generated suggestions and publishes the final feedback as inline comments in Bitbucket.

CodeGuardian can also run an optional optimization review mode that is separate from defect detection. This mode focuses on changed functions, methods and selected build/configuration files where the selected LLM can justify a safer change that reduces runtime, build time, repeated IO/network/database work, memory pressure or algorithmic cost.

This repository, `codeguardian-core`, contains the main agent logic. At the same time, its README acts as the global entry point for the whole project because the agent is the central element of the system.

## Project Repositories

The project contains the following components in one repository:

| Repository | Responsibility |
| --- | --- |
| `codeguardian-core` | Main Python agent, CLI, VS Code extension and technical documentation |
| `codeguardian-infra` | Local infrastructure for Jenkins, SonarQube, Prometheus, Pushgateway and Grafana |
| External demo repository | A pinned public codebase imported as a separate review target, described in the infrastructure demo guide |

## Repository independence

CodeGuardian does not require a bundled toy project. It can review other repositories when the required CI, static-analysis and pull request context is configured.

The real goal of CodeGuardian is to analyse different repositories in a CI/CD environment, as long as the required execution context is available:

- a pull request in Bitbucket,
- a Jenkins pipeline,
- SonarQube analysis,
- repository access from the agent,
- the expected PR metadata JSON contract.

The core logic and automated tests are independent of the external demonstration repository.

## Repository Structure

| Path | Purpose |
| --- | --- |
| `agent.py` | Compatibility entrypoint used by Jenkins and local executions |
| `codeguardian/runtime.py` | Runtime implementation of the agent |
| `codeguardian/models.py` | Data models and custom exceptions |
| `codeguardian/config.py` | Constants, environment configuration and cache helpers |
| `codeguardian/text.py` | File reading, text normalization, language detection and scope helpers |
| `codeguardian/validation.py` | Issue normalization and patch validation helpers |
| `codeguardian/comments.py` | Comment formatting and hidden metadata helpers |
| `codeguardian/input_contract.py` | Pipeline input JSON parsing |
| `codeguardian/sonarqube.py` | SonarQube result parsing and retrieval helpers |
| `codeguardian/ai.py` | AI batching, cache and generation helpers |
| `codeguardian/diff.py` | Shared git diff helpers for pull request scope detection |
| `codeguardian/performance.py` | Optional optimization review mode |
| `codeguardian/bitbucket.py` | Bitbucket REST and comment synchronization helpers |
| `codeguardian/cli.py` | Command-line entrypoint helper |
| `codeguardian/results_export.py` | Optional export of validated suggestions to `codeguardian-results.json` |
| `tools/codeguardian_cli.py` | Local CLI for listing, validating and applying exported suggestions |
| `ide/vscode-codeguardian/` | MVP VS Code extension for viewing and applying local suggestions |
| `docs/` | Architecture, pipeline, validation, synchronization and metrics documentation |
| `docs/ide-assistant.md` | IDE assistant usage and limitations |
| `requirements.txt` | Python dependencies for runtime and testing |
| `tests/` | Unit tests for internal agent behaviour |

## How the components work together

### codeguardian-core

This repository contains the Python agent that orchestrates the review process. The root `agent.py` file is kept as a stable entrypoint, while the code is exposed through the `codeguardian/` package to make the project easier to understand and evolve.

Its main responsibilities are:

- reading pull request metadata from Jenkins,
- retrieving SonarQube issues,
- filtering and normalising findings,
- resolving code scope,
- grouping findings before sending them to the model,
- optionally reviewing changed scopes for optimization opportunities,
- validating generated code replacements,
- synchronising inline comments in Bitbucket,
- optionally exporting validated suggestions for local IDE usage,
- exporting execution metrics.

### codeguardian-infra

This repository provides the Docker-based local environment used to run the system end to end.

It includes:

- Jenkins with Blue Ocean,
- SonarQube Community,
- Prometheus,
- Pushgateway,
- Grafana,
- a custom Jenkins image with Java, Python, Node and analysis tools.

Its purpose is to make the project reproducible and demonstrable.

### Demonstration target

The demonstration uses a separately fetched and version-pinned public Java project.

It is analyzed using genuine static-analysis findings and a reviewable pull request when the configured integrations are available.

See the infrastructure demonstration guide for exact version, preparation and limitations.

## Global Execution Flow

The expected end-to-end flow is:

```text
1. A developer opens a pull request in a target repository.
2. Bitbucket triggers the Jenkins pipeline.
3. Jenkins checks out the pull request code.
4. Jenkins runs SonarQube analysis.
5. Jenkins creates a JSON file with pull request metadata.
6. Jenkins executes the CodeGuardian agent.
7. The agent retrieves SonarQube issues.
8. The agent prepares code context and groups findings.
9. The AI model generates possible fix suggestions.
10. If enabled, the agent reviews changed functions, methods and selected build/configuration files for optimization opportunities.
11. The agent validates the generated replacements.
12. Valid suggestions are published as inline comments in Bitbucket.
13. If `CODEGUARDIAN_RESULTS_PATH` is set, the same final validated suggestions are exported to JSON for local IDE usage.
14. Execution metrics are pushed to Pushgateway.
15. Prometheus and Grafana expose the metrics.
```

## IDE Assistant

CodeGuardian can optionally export the final validated suggestions to a local `codeguardian-results.json` file. The export is disabled by default and is enabled with:

```bash
CODEGUARDIAN_RESULTS_PATH=codeguardian-results.json
```

The exported file can be consumed by `tools/codeguardian_cli.py` or by the MVP VS Code extension under `ide/vscode-codeguardian`. Both local tools apply suggestions only when the exported `original_code` still matches the current local file content. Apply records an exact local transaction so Undo can restore the previous file, including imports and auxiliary edits, provided no later edit has changed it.

## Core Design

The system clearly separates detection, generation and publication:

- SonarQube detects problems.
- The agent decides what to process and validates the results.
- AI proposes concrete code changes and optional non-blocking optimization suggestions.
- Bitbucket displays the final feedback inside the pull request.

This separation reduces operational risk compared to a direct LLM-only approach without validation barriers.

## JSON Contracts

CodeGuardian uses two different JSON contracts.

### 1. Pipeline input JSON

This JSON is created by Jenkins and consumed by the agent.

Required fields:

- `project_key`
- `pr_id`
- `repo_slug`
- `workspace`

Example:

```json
{
  "project_key": "my-project",
  "pr_id": "123",
  "repo_slug": "my-repo",
  "workspace": "my-workspace"
}
```

### 2. SonarQube findings JSON

The agent invokes the SonarQube MCP tool and receives findings as JSON. The agent then parses, cleans and prioritises that payload before calling the model.

## Bitbucket Integration

Bitbucket integration is split by responsibility:

- pull request comment reading: Atlassian Rovo MCP,
- inline comment creation and deletion: Bitbucket REST API.

This mixed model is used to keep better control over the inline comment lifecycle.

## Reliability Mechanisms

The agent includes safety barriers before publishing suggestions:

- strict prompt and response-format rules,
- issue normalization and deduplication,
- applicability check: `original_code` must match the real repository content,
- Python syntax validation with `ast.parse()`,
- Maven compile validation with `mvn compile` when a `pom.xml` file exists,
- incremental comment synchronization using content signatures.

These mechanisms do not guarantee perfect correctness, but they reduce the probability of publishing invalid suggestions.

## Optional Optimization Review

The optimization review is disabled by default and can be enabled per pipeline or per repository:

```text
CODEGUARDIAN_ENABLE_OPTIMIZATION_REVIEW=true
CODEGUARDIAN_OPTIMIZATION_MAX_SCOPES=10
CODEGUARDIAN_OPTIMIZATION_REQUIRE_CLEAR_GAIN=true
CODEGUARDIAN_OPTIMIZATION_CONTEXT_WINDOW=20
```

For demos, use fast mode to keep SonarQube review, Bitbucket comments, result export and metrics enabled while limiting optimization review:

```text
CODEGUARDIAN_DEMO_FAST_MODE=true
CODEGUARDIAN_ENABLE_OPTIMIZATION_REVIEW=true
CODEGUARDIAN_MAX_OPTIMIZATION_SCOPES=5
CODEGUARDIAN_OPTIMIZATION_ONLY_CHANGED_FILES=true
CODEGUARDIAN_OPTIMIZATION_BATCH_SIZE=3
CODEGUARDIAN_SKIP_OPTIMIZATION_FOR_CONFIG_FILES=true
```

For the fastest possible demo, disable only the optional optimization path:

```text
CODEGUARDIAN_ENABLE_OPTIMIZATION_REVIEW=false
```

The previous `CODEGUARDIAN_ENABLE_PERFORMANCE_REVIEW`, `CODEGUARDIAN_PERFORMANCE_MAX_SCOPES`, `CODEGUARDIAN_PERFORMANCE_MIN_COMPLEXITY_GAIN` and `CODEGUARDIAN_PERFORMANCE_CONTEXT_WINDOW` names remain supported for existing pipelines.

This mode analyses only changed pull request scopes. Candidate scopes are functions or methods resolved from changed lines in the diff, plus selected build/configuration files such as `Jenkinsfile`, `pom.xml`, `build.gradle`, `package.json`, Docker and CI files. Generated files, dependency folders, build folders, caches and common test paths are excluded conservatively.

The selected LLM is asked for at most one optimization suggestion per candidate. A suggestion must include the detected runtime/build problem, current estimated time/space or build/runtime cost, proposed estimated cost, a justification and direct replacement code. Suggestions still pass the same normalization, patch applicability and Python syntax validation barriers before Bitbucket publication.

This is a best-effort code review signal, not a replacement for benchmarks, profiling, compilation or tests.

The token cost is controlled by:

- limiting the number of changed files sent to the model,
- limiting the number of optimization scopes,
- validating that proposed replacements match the current file before publication.

## Observability

Analysis metrics are exported to Pushgateway, including:

- analysis latency,
- prompt tokens,
- response tokens,
- total tokens,
- cached tokens,
- cache hits and misses,
- SonarQube findings,
- generated, dropped and final issues,
- Bitbucket comments created, reused, resolved, deleted, kept and failed,
- last execution timestamp.

In addition, the agent logs:

- cache behaviour,
- validation summary,
- inline synchronization summary.

This makes the execution easier to monitor, evaluate and troubleshoot across builds.

## Runtime Requirements

Main environment variables (OpenAI key required only with `CODEGUARDIAN_LLM_PROVIDER=openai`):

- `SONARQUBE_AUTH_TOKEN`
- `OPENAI_API_KEY`
- `BITBUCKET_EMAIL`
- `BITBUCKET_API_TOKEN`
- `ATLASSIAN_MCP_AUTH_HEADER`

Additional optional variables are available for cache configuration, endpoints, grouping behaviour and optimization review.
`CODEGUARDIAN_COMMENT_SYNC_MODE` controls obsolete CodeGuardian inline comments:
`resolve` resolves obsolete threads, `delete` preserves the previous deletion behaviour and `keep` leaves them untouched. The default is `resolve`.

## Quickstart (Windows PowerShell)

Execute these commands from the root of the unified CodeGuardian repository:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r codeguardian-core\requirements.txt
.\.venv\Scripts\python.exe codeguardian-core\agent.py --help
.\.venv\Scripts\python.exe codeguardian-core\agent.py --doctor
```

The doctor checks whether the required settings and Docker CLI are available. Missing credentials are reported by name without showing their values. Choose `CODEGUARDIAN_LLM_PROVIDER=openai` (default) or `ollama`. With OpenAI, `OPENAI_MODEL` defaults to `gpt-6.1-sol`; `OPENAI_TIMEOUT_SECONDS` (default `90`) and `OPENAI_MAX_OUTPUT_TOKENS` (default `8192`) control requests. With Ollama, `OLLAMA_MODEL` defaults to `qwen3.5:9b`, `OLLAMA_BASE_URL` defaults to `http://127.0.0.1:11434`, and no OpenAI key is required. To check only the model connection without CI credentials, run `agent.py --check-llm`. See [the local AI guide](../docs/LOCAL_AI.md) for Windows and Docker. `BATCH_CACHE_PATH` defaults to `~/.cache/codeguardian/openai_batches.json` (with provider-specific cache keys) and `BATCH_CACHE_MAX_AGE_SECONDS` defaults to `86400`.

To launch an actual review, run the command from the **checkout root of the project being analyzed**, where the relevant source files and `pom.xml` are present:

```powershell
$env:CODEGUARDIAN_RESULTS_PATH = "codeguardian-results.json"
python C:\ruta\a\CodeGuardian\codeguardian-core\agent.py --file data.json
```

The file `data.json` must identify the SonarQube project key, existing Bitbucket pull request ID, repository slug and workspace, using the JSON contract documented above. Full execution needs the matching SonarQube analysis, Docker MCP, Bitbucket and Atlassian credentials. See [the external real-world demo](../docs/realworld-demo/README.md) for the repository preparation and Jenkins pipeline.

### Preview with a SonarQube JSON export

For an initial review without Jenkins or Bitbucket, export the SonarQube findings as JSON from the project and open a terminal **in the source repository's checkout root**. Choose a provider (for example, Ollama with an installed local model) and run:

```powershell
$env:CODEGUARDIAN_LLM_PROVIDER = "ollama"
$env:OLLAMA_MODEL = "qwen3.6-fast:latest"
& "C:\ruta\a\CodeGuardian\.venv\Scripts\python.exe" "C:\ruta\a\CodeGuardian\codeguardian-core\agent.py" --sonar-json .\sonar-issues.json --project-key "my-project" --preview-output .\codeguardian-results.json
```

The JSON file accepts a standard SonarQube `{"issues":[...]}` response, where each finding specifies `key`, `severity`, `textRange.startLine`, `message`, and `component` (for example `my-project:src/main/java/Example.java`). It also accepts normalized CodeGuardian issue records. The preview looks up matching source files from the current checkout, limits analysis to existing paths, generates suggestions and validates them before exporting `codeguardian-results.json` and the standalone **`codeguardian-report.html`**. Open the HTML file in a browser to inspect individual fixes side by side and filter suggestions.

To create the HTML view from previously exported results without an OpenAI call:

```powershell
python C:\ruta\a\CodeGuardian\codeguardian-core\agent.py --render-results .\codeguardian-results.json --preview-html .\codeguardian-report.html
```

Local preview makes **no calls to Jenkins, Bitbucket or the SonarQube MCP** and does not modify source code. Ollama sends model requests only to the configured local server; OpenAI calls may be billed. Reusing an unchanged batch hits the local cache. If the export has no applicable findings, it writes empty results and a report without a model call.

The full CI flow requires the same source checkout as the SonarQube project, a real Bitbucket PR and accessible services. `CODEGUARDIAN_SONAR_NEW_CODE_ONLY=true` optionally asks SonarQube to restrict findings to its new-code period; the default allows whole-project findings, which is necessary when Community Build cannot isolate PR-only issues.

## Tests

The repository includes a first unit test suite focused on the internal behaviour of the agent. These tests do not depend on Jenkins, Bitbucket, SonarQube or a specific demo repository.

Run the tests with:

```bash
pytest -q
```

The suite lives under `tests/unitario`, `tests/componente` and `tests/integracion`. It covers input contracts, language and scope detection, issue normalization, patch applicability, syntax/build validation, review caching, structured OpenAI responses, credential diagnostics, optimization safeguards, Bitbucket synchronization, local review tools and metrics.

The current suite is mainly a characterization suite. It captures the present behaviour of the core agent so that internal refactoring can be done with lower regression risk.

## Workflow Diagram

<img src="docs/Diagrams/workflow/workflow.png" alt="CodeGuardian workflow diagram" width="800">

## Technical Documentation

- [docs/architecture.md](docs/architecture.md)
- [docs/agent.md](docs/agent.md)
- [docs/validation.md](docs/validation.md)
- [docs/bitbucket-sync.md](docs/bitbucket-sync.md)
- [docs/pipeline.md](docs/pipeline.md)
- [docs/metrics.md](docs/metrics.md)
- [docs/demo.md](docs/demo.md)

## Current Scope and Limitations

- The strongest per-file syntax validation is currently implemented for Python.
- Java projects with Maven are also validated at project level with `mvn compile` when `pom.xml` is present.
- Other ecosystems still use applicability validation without compilation or tests by default.
- Part of scope detection in brace-based languages is heuristic.
- Optional optimization review is conservative and based on changed function/method scopes and selected build/configuration files; it does not replace profiling or benchmarks.
- The current automated tests focus on internal core logic, not on full external-service integration.

## Status

The repository provides a stable baseline for automated pull request review in CI/CD environments, with emphasis on safe publication, traceability, observability and future extensibility to different target repositories.
