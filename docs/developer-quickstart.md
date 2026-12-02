# CodeGuardian: developer quickstart

The local app runs a real code scan and offers bounded fixes with evidence. The separate [showcase](../showcase/) displays archived examples.

## Start

Requires Python 3.11+, Git and a repository with a commit:

```bash
python -m pip install ./codeguardian-core
codeguardian-app
```

The app opens on a private random `127.0.0.1` port. Select a Git repository and press **Run review**. Launch with `codeguardian-app --repository /path/to/project` to preselect it. The default OpenGrep scan is entirely local: **no SonarQube account, project key, token or Node.js is required**.

CodeGuardian reviews the **committed HEAD** in a separate checkout. **Staged changes, unstaged changes, untracked files and ignored files** are excluded from this snapshot, and your original worktree stays untouched. If you want any of those changes reviewed, commit them first. The separate checkout ensures the review and Docker verification refer to the same pinned revision.

## First-run tooling

The default **OpenGrep** scanner uses rules bundled with CodeGuardian; scanning never fetches rules or sends code to a service. The **OpenGrep executable is not included in the Python package**. If it is missing, explicitly tick the installation consent box to allow a one-time download from the official release, verified against its published SHA-256. Without that permission or an existing binary, the local scan fails closed. Unsupported platforms can [install OpenGrep manually](https://github.com/opengrep/opengrep/releases).

For model-generated corrections, install and start [Ollama](https://ollama.com/download). With the default `auto` model setting, CodeGuardian checks RAM, available NVIDIA VRAM and installed models, then chooses a conservative coding model (currently from the 1.5B, 7B and 14B Qwen2.5-Coder catalog). A model download requires explicit consent in the app (or `--install-model` on the CLI); `pip install` downloads no models. Built-in safe Python whitespace corrections work without Ollama **after a successful OpenGrep scan**. When model inference is unavailable, affected findings are rejected with a reason and are **NOT_VERIFIED**; no model-generated correction is invented.

Use **Advanced settings** to switch to SonarQube only if you already have a reachable server and a project key; its token is optional if authentication is not needed or supplied through the environment. The scanner selector does not affect the local-only default. You can also choose OpenAI, but it requires explicit consent to send selected source code externally and an existing `OPENAI_API_KEY`. Separate opt-ins govern scanner downloads, local model downloads and external source transfer.

## Supported languages and limits

The bundled OpenGrep rules and patch pipeline currently cover **Python (`.py`) and Java (`.java`)**. Python proposal validation checks syntax and function identity; Java uses conservative method-boundary and signature checks. A valid proposal is not proof that the code compiles or behaves correctly. Automatic verification has narrower test-layout requirements, described below.

## Proof of tests

If CodeGuardian proposes a change and detects a supported test layout, it attempts isolated verification with Docker. The verifier requires an already installed trusted image and, where necessary, offline dependencies:

| Project | Default Docker image | Supported baseline |
| --- | --- | --- |
| Java | `maven:3.9-eclipse-temurin-21` | Tracked root `pom.xml`; offline Maven compilation and tests |
| Python | `python:3.11-slim-bookworm` | Tracked `tests/` discoverable with standard-library `unittest`; dependencies preinstalled |

Docker and Maven dependencies are **not** installed or downloaded silently. The verifier works with a trusted image already available in a **local** Docker engine, with networking disabled. If its prerequisites are missing, verification is **NOT_RUN**. Python `pytest`-only layouts, Java Gradle builds, JavaScript/TypeScript and other languages do not have automatic test verification in this release. `VALIDATED` means that the candidate passed the available tests after a healthy baseline, **not** that the patch is semantically correct or authorized for deployment.

## Results and CLI

Review candidates, diffs, rejection reasons and test counts in the same page. Download JSON reports or inspect the local record under `~/.codeguardian/runs/<run-id>/`. No source files are modified or merged.

For scripting:

```bash
codeguardian --repository /path/to/clean/git/repo --scanner opengrep --output review.json
```

The direct CLI refuses tracked-file changes; start with a completely clean checkout to avoid untracked source affecting local scans. The app creates an isolated committed snapshot automatically. `--install-scanner` and `--install-model` explicitly authorize first-time downloads. SonarQube is an optional CLI mode requiring `--scanner sonar --project your-key --sonar-url https://sonar.example.org --sonar-hosts sonar.example.org` (and a token if your server requires one). To verify a report separately, consult the [CLI verifier](../README.md#verify-proposals-in-isolated-docker-rc3).
