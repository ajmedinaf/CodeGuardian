# CodeGuardian

[![CI](https://github.com/ajmedinaf/CodeGuardian/actions/workflows/codeguardian-quality-gates.yml/badge.svg)](https://github.com/ajmedinaf/CodeGuardian/actions/workflows/codeguardian-quality-gates.yml)
[![1st Prize Cátedra INDRA](https://img.shields.io/badge/1st_Prize-C%C3%A1tedra_INDRA_UniOvi_2025--2026-b63723)](https://www.funiovi.org/empresas/noticias/-/asset_publisher/wBPvnuGZI84p/content/catedra-ind-8)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-17292d)
[![License: MIT](https://img.shields.io/badge/license-MIT-45544d)](LICENSE)

**Local-first code review with executable verification.** CodeGuardian scans a pinned Git revision with offline OpenGrep rules (or an optional SonarQube server), generates bounded line or function-level fix proposals using local models via Ollama (or optional OpenAI), and verifies each candidate against a clean baseline inside an isolated, credential-free Docker worker before a developer reviews it.

> **Recognition:** Originated as a BSc Thesis in Computer Engineering at the University of Oviedo and awarded **1st Prize in the Cátedra INDRA Awards (2025–2026)** with a score of **9.82 / 10** (highest among 22 BSc & MSc submissions) — [official resolution](https://www.funiovi.org/empresas/noticias/-/asset_publisher/wBPvnuGZI84p/content/catedra-ind-8).

[Download CodeGuardian v1.0.0](https://github.com/ajmedinaf/CodeGuardian/releases/tag/v1.0.0)

## Recorded evidence: Apache Commons Compress 1.28.0

In the bundled Apache Commons Compress case, 3 of 4 compiling candidate patches failed existing tests. In the isolated replay, baseline and candidate completed the suite with 4,132 tests reported, 0 failures.

CodeGuardian was evaluated on real SonarQube findings from **Apache Commons Compress 1.28.0** (pinned commit `852d9c23b94127feafc1649d9c7f13d4df338845`), including both positive full-suite passes and explicit rejection of invalid generated patches:

| Recorded run | Outcome | Takeaway |
| --- | --- | --- |
| Isolated Docker verifier (`java:S9354` patch in `ClassBands.java`) | Baseline & candidate compiled and passed **4,132 JUnit tests (0 failures, 0 errors, 30 skipped)** offline | End-to-end credential-free proof with unchanged original checkout |
| Jenkins #7 batch audit (35 attempts, 6 accepted, 4 compiled) | 3 of 4 compiling patches failed JUnit; 1 had no matching test | Compilation alone is not enough — test execution catches regressions |
| Fresh Ollama replay on `java:S9354` (`Integer::compare`) | Rejected at Maven compile (`COMPILE_FAILED`), source restored byte-for-byte | Static formatting checks do not replace real compilation |

### Check recorded evidence (no Docker or model needed)

This command checks the archived evidence. It does not rerun Maven, Docker, or a model.

```bash
python examples/apache-commons-compress/demo.py verify
```

Full artifacts, logs, and provenance are documented in [examples/apache-commons-compress/README.md](examples/apache-commons-compress/README.md).

## Architecture

```mermaid
flowchart TD
    git["Pinned Git revision"]
    scan["Static analysis: offline OpenGrep or optional SonarQube"]
    propose["Bounded LLM fix proposals: Ollama or opt-in OpenAI"]
    baseline["Isolated Docker: verify the baseline without credentials"]
    candidate["Isolated Docker: verify the candidate separately without credentials"]
    verdict["Developer reviews the verification verdict"]
    git --> scan --> propose --> baseline
    baseline -->|Passing baseline| candidate --> verdict
    baseline -->|Failed baseline| verdict
```

The reviewer does not execute target code or change your working tree. Verification runs in a separate, credential-free process. CodeGuardian does not open pull requests or merge changes automatically.

## Run a fresh review (setup required)

Requires **Python 3.11+**, **Git**, and a repository with at least one commit.

### 1. Local web app

```bash
python -m pip install ./codeguardian-core
codeguardian-app
```

Opens locally on `127.0.0.1`. Select a Git repository and run a review against its committed `HEAD` in an isolated snapshot. Reports are saved under `~/.codeguardian/runs/`. See [docs/developer-quickstart.md](docs/developer-quickstart.md) for first-run scanner/model consent and setup details.

### 2. CLI review

```bash
codeguardian --repository /path/to/repo --output review.json \
  --scanner opengrep --max-issues 3
```

- First-time downloads are always explicit (`--install-scanner`, `--install-model`).
- Optional SonarQube mode: `--scanner sonar --project <key> --sonar-url <url> --sonar-hosts <host>`.
- Optional OpenAI provider requires explicit `--allow-external-code` and `OPENAI_API_KEY`.
- Exit codes: `0` complete without rejections, `2` some candidates rejected, `3` fail-closed error.

### 3. Isolated Docker verification

Run the verifier separately on a host with a local Docker daemon and **no scanner or model API tokens**:

```bash
# Java (Maven, offline cache volume)
codeguardian-verify --repository /path/to/repo --report review.json \
  --output proof.json --language java \
  --image maven:3.9-eclipse-temurin-21 --maven-cache-volume my-curated-maven-cache

# Python (standard-library unittest under tracked tests/)
codeguardian-verify --repository /path/to/repo --report review.json \
  --output proof.json --language python \
  --image python:3.11-slim-bookworm
```

Exit codes: `0` all candidates passed real tests against a passing baseline, `2` not validated, `3` invalid input or environment failure.

## Security & isolation guarantees

- **Pinned revision & integrity checks:** Recomputes scope bounds, source SHA-256, replacement SHA-256, and unified diffs against the exact reviewed Git commit before Docker starts.
- **Hardened worker container:** Non-root (`UID 10001`), `--read-only` root filesystem, `--network none`, `--cap-drop ALL`, `--security-opt no-new-privileges`, and strict PID/CPU/memory/time limits. Neither the original `.git` tree nor the Docker socket is mounted.
- **Baseline-gated proof:** Runs a real baseline compile + test pass before any candidate. Zero executed tests, reduced test counts, or increased skipped tests fail verification.
- **Bounded scope (`--scope auto|function|line`):** CodeGuardian (not the model) controls file path, commit SHA, and function interval (up to 180 lines / 16,000 chars), validating Python AST/signatures and Java method boundaries before any container run.

## Repository layout

```text
codeguardian-core/                 Core Python package (CLI, local web app, OpenGrep rules, Docker verifier, 98 tests)
docs/developer-quickstart.md       Local setup, consent model, and supported verification layouts
examples/apache-commons-compress/  Reproducible Apache Commons Compress 1.28.0 case study and archived evidence
Dockerfile.reviewer                Hardened non-root reviewer image (UID 10001)
.github/workflows/                 CI quality gates (pytest, wheel smoke test, pip-audit, container check)
```

## Scope & limitations

- **Languages:** Bundled OpenGrep rules and bounded patches currently target **Python (`.py`)** and **Java (`.java`)**.
- **Automated verification:** Supports Maven projects with a root `pom.xml` and Python projects using standard-library `unittest` under `tests/`. Other build systems or `pytest`-only suites report `NOT_RUN`.
- **No false guarantees:** Passing existing tests demonstrates compatibility with those tests, **not** formal semantic correctness or deployment approval.
- **License:** Original CodeGuardian code is released under the [MIT License](LICENSE). Third-party examples and archived evidence retain their upstream terms.
