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

New here? [Getting started](docs/getting-started.md) ·
[FAQ](docs/faq.md) (SmartScreen/Gatekeeper, baselines, suppression) ·
[Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) ·
[Contributing](CONTRIBUTING.md)

## Use it on your code

```bash
python -m pip install .
```

```bash
codeguardian /path/to/project
```

| You want | Command |
| --- | --- |
| Review findings from Semgrep, CodeQL, SonarQube… | `codeguardian . --findings report.sarif` (or a Sonar `/api/issues/search` JSON) |
| Review a public repository by URL | `codeguardian https://github.com/owner/repo` (shallow clone to a temp folder; `--keep-clone` to keep it) |
| Fail a CI job on findings | `codeguardian scan . --fail` (`--json` for machine output) |
| Fail CI only on **new** findings | `codeguardian scan . --write-baseline` once, commit `.codeguardian-baseline.json`, then `codeguardian scan . --baseline --fail` |
| SARIF for GitHub Security | `codeguardian scan . --sarif codeguardian.sarif` |
| HTML report for a client or manager | `codeguardian scan . --report report.html`, or the download button in the browser |
| Update CodeGuardian | `codeguardian update` (checksum-verified; `--check` to only look) |
| Claude proposals (opt-in, code leaves the machine) | `codeguardian . --ai anthropic` with `ANTHROPIC_API_KEY` set |

Without any AI you still get every rule-based fix.

## Local AI, in tiers

Some findings need judgement, not just a rule. Those use a **local** coding
model: your code never leaves the machine. CodeGuardian detects your RAM and
GPU, recommends a tier, and downloads the model once (SHA-256 verified,
resumable) when you click **Activate local AI** in the browser — or run
`codeguardian models activate`. The security specialisation is in the prompt
(CWE and the safe pattern for each rule) and in the checks that follow every
proposal, not in a separate "cybersecurity model".

| Tier | For | Model | One-time download |
| --- | --- | --- | --- |
| Lite | 8 GB RAM, no GPU | Qwen2.5-Coder 3B (Q4_K_M) | 2.1 GB |
| Standard | 16 GB RAM (default) | Qwen2.5-Coder 7B (Q4_K_M) | 4.7 GB |
| Pro | 24 GB VRAM, or 32 GB Mac | Qwen3-Coder 30B-A3B (Q4_K_M) | 18.6 GB |
| Enterprise | company server on the LAN | served by your IT team | none |

```bash
codeguardian models                                   # tiers for this machine
codeguardian models activate                          # recommended tier, once
codeguardian . --model-tier pro                       # force a tier
codeguardian . --ai-endpoint http://ai-server:11434   # Enterprise: LAN server
```

Nothing else to install: CodeGuardian downloads the official
[llama.cpp](https://github.com/ggml-org/llama.cpp) `llama-server` binary for
your machine (pinned build, SHA-256 verified, 16–33 MB) together with the
model, caches both per user, and runs the model itself on loopback
(127.0.0.1, ephemeral port, per-launch API key). No Ollama, no account, no
key. Supported: Windows x64/ARM64, Linux x64/ARM64 and Apple Silicon Macs
(Pro uses the Vulkan build on Windows/Linux with a GPU, Metal on Macs); on
other platforms the rule-based fixes still work and AI proposals need the
Enterprise endpoint or an explicit cloud provider. If you already run
Ollama, CodeGuardian can still use it (`--ai ollama`), and Enterprise points
at the same API on a server inside your company.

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

Repeat scans are incremental: findings for files whose content has not changed are reused
from a per-user cache (rule id, line and confidence only — never source code or snippets),
invalidated automatically when the rules change, and uncached files are analysed in
parallel. `--no-cache` and `--jobs 1` turn both off (`CODEGUARDIAN_NO_CACHE=1` and
`CODEGUARDIAN_JOBS` do the same); findings and their order are identical either way.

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
| `marshal`/`dill`/`shelve` loading | AI proposal |
| JWT signature verification off | turned back on |
| lxml resolving external entities (XXE) | safe parser |
| request to a user-controlled URL (SSRF) | AI proposal |
| file path built from user input | AI proposal |
| `random` used for a token or password | `secrets.choice` |
| CORS `*` with credentials | credentials off |
| `tempfile.mktemp`, world-writable `chmod` | AI proposal / owner-only |

Java: weak hashes (fixed by rule) and `Runtime.exec`. Any text source: leaked provider keys.
Where a mechanical fix could change behaviour, CodeGuardian does not guess and asks the AI instead.

Beyond Python, 139 rules in total cover:

- **JS/TS, Go, PHP, Ruby, C/C++, C# and Java**: DOM and framework XSS,
  SSTI, NoSQL/LDAP/XPath injection, SSRF, zip slip, unsafe deserialization,
  JWT misuse, broken crypto and TLS verification off, prototype pollution,
  open redirect, postMessage without an origin check, C's banned APIs and
  format strings. Taint is tracked inside each file; comments and string
  contents are masked first, so examples in comments do not fire.
- **Supply chain, CI and IaC**: GitHub Actions script injection,
  `pull_request_target` checking out the PR, unpinned actions, broad token
  permissions, secrets echoed in logs, `curl | sh`, install scripts that
  download and run code, dependency confusion (`--extra-index-url`),
  typosquatting against a curated offline list, Dockerfile and Compose
  escapes, privileged Kubernetes, Terraform security groups open to the
  world on sensitive ports, public buckets and databases, wildcard IAM,
  `.env` and service-account keys in the tree. GitLab CI included.
- **The agent dome**: invisible Unicode (with the hidden payload decoded),
  executable or auto-approving agent configuration, provider/credential
  redirection, dangerous MCP servers, dangerous instructions in
  `AGENTS.md`/`CLAUDE.md`/skills, combinatorial prompt-injection detection,
  hidden HTML/Markdown, encoded payloads, instruction-shaped filenames,
  Markdown image exfiltration gadgets and symlinks escaping the repository.
  Every accept/reject/undo is written to a hash-chained decision log
  (`.codeguardian/audit.jsonl`); `codeguardian audit verify .` proves it
  was not rewritten. Reviewed exceptions can be suppressed per rule on the
  line itself: `codeguardian:ignore=<rule-id>`.

Imports and shadowing are resolved: a renamed `import subprocess as sp` is still
checked, while your own `def eval(...)` is not flagged. A small intra-file taint
analysis follows data from `input()`, `request`, sockets (high confidence) and
`argv`/`environ`/argparse (medium) into sinks such as `eval`, SQL, `pickle` and
shell commands. Sinks fed only by literals or internal constants are not
flagged; sinks fed by values of unknown origin are reported at medium severity
and confidence instead of high. It does not follow data between functions or
files, so treat medium-confidence findings as "probably intentional, check
once" and import SARIF for breadth. Precision and recall on the labelled
corpus in `benchmarks/` are measured by `python benchmarks/run.py`. An
external comparison against Semgrep on Django, Express and Gin — methodology,
manual classification and honest limits — is in
[docs/benchmark.md](docs/benchmark.md). A minimal VS Code extension lives in
[`vscode/`](vscode/), and the static landing page in [`site/`](site/).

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
  ai.py        local tiers, Ollama, Anthropic, OpenAI
  runtime.py   embedded llama.cpp download and process           server.py    local web app (ui/)
  files.py     safe file access, redaction         sandbox.py   optional Docker tests
  scan_cache.py incremental cache, parallel scan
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

- Built-in rules are precise rather than exhaustive, not a replacement for a
  full SAST. Import SARIF for breadth. Taint does not cross functions or
  files; authorization/IDOR, business-logic races, memory safety beyond
  banned C APIs, dependency CVEs (needs a live database) and anything that
  needs execution or the cloud are out of scope by design.
- Files over 512 KiB, non-UTF-8 files and symlinks are skipped, and the skip is reported
  in the terminal and the browser instead of passing as a clean scan.
- A passing re-scan or test run is evidence, not proof that behaviour is unchanged.
- Undo lasts while the app is running; commit your work before large reviews.

## Development

```bash
python -m pip install -r requirements.txt
```

```bash
python -m pip install -e ".[dev]"   # mypy + coverage; requirements.txt locks pytest + ruff
```

```bash
ruff check . && python -m pytest
```

```bash
python -m mypy  # strict typing over the codeguardian package (config in pyproject.toml)
python -m coverage run -m pytest && python -m coverage report  # floor: 88%
```

Design notes: [review UI](docs/frontend-ui.md) ·
[PyInstaller onefile vs onedir, measured](docs/pyinstaller.md).

`node scripts/screenshots.js` drives the demo in a real browser and regenerates the images
(needs Playwright, and ffmpeg for the GIF).

## Code signing policy

Linux release artifacts are signed keylessly with Sigstore/Cosign in GitHub
Actions; verification commands are in [docs/signing.md](docs/signing.md).
Windows signing through SignPath Foundation is prepared in the release
workflow and activates once the project is approved and configured.

Free code signing provided by SignPath.io, certificate by SignPath Foundation.

macOS builds are not yet signed or notarized.

## Background

Started as a BSc thesis in Computer Engineering at the University of Oviedo and awarded
[1st Prize in the Cátedra INDRA Awards 2025–2026](https://www.funiovi.org/empresas/noticias/-/asset_publisher/wBPvnuGZI84p/content/catedra-ind-8).
The original evaluation on Apache Commons Compress is archived in
[examples/apache-commons-compress](examples/apache-commons-compress/README.md).
