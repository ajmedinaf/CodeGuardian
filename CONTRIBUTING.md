# Contributing
Thanks for helping. CodeGuardian is local-first: no telemetry, no accounts,
no runtime dependencies, nothing applied without a human Accept. PRs that
break those invariants will be asked to change.

## Setup (Python 3.11+)
```bash
git clone https://github.com/ajmedinaf/CodeGuardian && cd CodeGuardian
python -m pip install -r requirements.txt   # locked pytest + ruff
python -m pip install -e ".[dev]"           # adds mypy + coverage
ruff check . && python -m mypy && python -m pytest
python -m codeguardian demo
```

## Rules & fixes
- A new rule needs: detection, a labelled corpus case in benchmarks/,
  tests (true positive + near-miss false positive), and README table entry.
- Mechanical fix only when behaviour-preserving; otherwise AI proposal.
- Mask comments/strings; resolve imports/shadowing; no cross-file taint claims.
- Precision over recall: a noisy rule is worse than a missing one.

## PRs
Small, one concern, tests + ruff + mypy (strict) green, CHANGELOG
[Unreleased] entry.
Explain user-visible behaviour change and security impact. Never commit
secrets, baselines with real findings from private code, or model binaries.
Security vulnerabilities: do NOT open a public issue — see SECURITY.md.
