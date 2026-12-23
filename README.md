# CodeGuardian

![CodeGuardian: security fixes you approve one diff at a time](docs/images/banner.svg)

[![CI](https://github.com/ajmedinaf/CodeGuardian/actions/workflows/codeguardian-quality-gates.yml/badge.svg)](https://github.com/ajmedinaf/CodeGuardian/actions/workflows/codeguardian-quality-gates.yml)
[![1st Prize Cátedra INDRA](https://img.shields.io/badge/1st_Prize-C%C3%A1tedra_INDRA_UniOvi_2025--2026-b63723)](https://www.funiovi.org/empresas/noticias/-/asset_publisher/wBPvnuGZI84p/content/catedra-ind-8)
[![License: MIT](https://img.shields.io/badge/license-MIT-45544d)](LICENSE)

CodeGuardian finds security problems in your code with deterministic rules.
It proposes a concrete patch for each one, with a plain-language explanation and a diff.
Nothing changes until **you** press Accept, and every change can be undone.

![Demo: review a finding, accept it, reject another, undo](docs/images/demo.gif)

## Quickstart

Needs Python 3.11+. No dependencies, accounts or API keys.

```bash
git clone https://github.com/ajmedinaf/CodeGuardian
```

```bash
cd CodeGuardian
```

```bash
python -m codeguardian demo
```

Your browser opens on a small, deliberately vulnerable shop (a throwaway copy). The scan, diffs,
checks, Accept and Undo are real. The two AI answers in the demo are pre-written samples, so it
works offline.

## Use it on your code

```bash
python -m pip install .
```

```bash
codeguardian /path/to/project
```

| You want | Command |
| --- | --- |
| Local AI proposals (code stays on your machine) | run [Ollama](https://ollama.com/download) with a coding model; it is picked up automatically |
| Claude proposals | `codeguardian . --ai anthropic` with `ANTHROPIC_API_KEY` set |
| OpenAI proposals | `codeguardian . --ai openai` with `OPENAI_API_KEY` set |
| Review findings from Semgrep, CodeQL, SonarQube… | `codeguardian . --findings report.sarif` (or a Sonar `/api/issues/search` JSON) |
| Fail a CI job on findings | `codeguardian scan . --fail` (`--json` for machine output) |

Without any AI you still get every rule-based fix.

Keyboard: <kbd>J</kbd>/<kbd>K</kbd> move, <kbd>A</kbd> accept, <kbd>R</kbd> reject, <kbd>/</kbd> search.

## On a large codebase

Measured on [Django](https://github.com/django/django) (commit `bb4be85`, 3,054 source files) in a
4-core Linux container:

| | |
| --- | --- |
| First scan | about 9 s, 63 MB of memory |
| Accept a fix afterwards | 0.6 s (only the changed file is analysed again) |
| Findings | 235, of which 65 are outside tests and docs |
| Rule-based fixes offered for those 65 | 2; the rest need an AI proposal or a person |
| Django's test suite (20,152 tests) with those 2 fixes | no new failures |

The review screen opens on source code (tests and docs are one click away), filters by status,
severity, rule and path, and can dismiss every finding of one rule in the current view at once.
Rejecting never writes to a file.

Expect to triage. The rules read one file at a time and do not follow data between functions, so
many SQL findings in a database layer are intentional, and `pickle` in a cache backend is a risk you
may well accept. An earlier version also offered a SHA-256 "fix" inside Django's `MD5PasswordHasher`;
the test suite failed, and fixes like that are no longer offered.

## What it detects

| Python rule | Mechanical fix |
| --- | --- |
| `eval` on data | `ast.literal_eval` |
| `os.system`, `shell=True` | argument list, for literal commands |
| unsafe `yaml.load` | `yaml.safe_load` |
| `verify=False` | removed |
| hard-coded password or token | read from an environment variable |
| MD5 / SHA-1 | SHA-256 |
| `debug=True` | `debug=False` |
| bare `except`, mutable default argument | rewritten |
| SQL built from strings, `pickle.loads` | AI proposal |

Java: weak hashes (fixed by rule) and `Runtime.exec`. Any text source: leaked provider keys.
Where a mechanical fix could change behaviour, CodeGuardian does not guess and asks the AI instead.

## How it works

```mermaid
flowchart LR
    A[Your folder] --> B[Deterministic rules<br>+ imported SARIF / Sonar]
    B --> C[Proposal<br>rule fix or AI]
    C --> D[Checks: syntax,<br>re-scan, optional tests]
    D --> E{You decide}
    E -- Accept --> F[Write exactly that diff]
    E -- Reject --> G[File untouched]
    F -. Undo .-> A
```

```text
codeguardian/
  rules.py     detection and mechanical fixes      patches.py   diff and checks
  reports.py   SARIF / Sonar import                project.py   findings and decisions
  ai.py        Ollama, Anthropic, OpenAI           server.py    local web app (ui/)
  files.py     safe file access, redaction         sandbox.py   optional Docker tests
```

## Safety

- **You apply, never the tool.** Accept carries a fingerprint of the diff you saw. If the file or
  proposal changed, nothing is written.
- **AI output is constrained.** It can only replace a snippet that exists exactly once near the
  finding, add standard-library imports, and must leave valid Python. Read the diff anyway.
- **Cloud AI is opt-in.** Only `--ai anthropic|openai` sends code out: the lines around the finding
  you open, with recognised secrets redacted. Redaction is pattern-based, not a guarantee.
- **Keys** are read from environment variables and never written to disk.
- **Local server** listens on `127.0.0.1` only, with a per-launch token, Origin and Host checks and
  a strict Content-Security-Policy. It is not meant to be exposed to a network.
- **Files:** symlinks and paths outside the project are refused; writes are atomic; `.gitignore`
  is honored.

## Run your tests before accepting (optional)

With Docker running and a local image, a **Run tests first** button appears. It runs your tests on a
throwaway copy with the change applied: no network, no credentials, no capabilities.

```bash
docker pull python:3.11-slim-bookworm
```

The default command is `python -m unittest discover -s tests`. For anything else, use
`--test-image` and `--test-cmd`; the image must already contain your dependencies.

## Limits

- Built-in rules are a small, precise set, not a replacement for a full SAST. Import SARIF for breadth.
- A passing re-scan or test run is evidence, not proof that behaviour is unchanged.
- Undo lasts while the app is running; commit your work before large reviews.

## Development

```bash
python -m pip install -r requirements.txt
```

```bash
python -m pip install -e .
```

```bash
ruff check . && python -m pytest
```

`node scripts/screenshots.js` drives the demo in a real browser and regenerates the images
(needs Playwright, and ffmpeg for the GIF).

## Background

Started as a BSc thesis in Computer Engineering at the University of Oviedo and awarded
[1st Prize in the Cátedra INDRA Awards 2025–2026](https://www.funiovi.org/empresas/noticias/-/asset_publisher/wBPvnuGZI84p/content/catedra-ind-8).
The original evaluation on Apache Commons Compress is archived in
[examples/apache-commons-compress](examples/apache-commons-compress/README.md).
