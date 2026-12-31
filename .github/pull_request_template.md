## What / why

## Checklist
- [ ] `ruff check . && python -m mypy && python -m pytest` green
- [ ] Tests for new/changed rule (positive + near-miss) / behaviour
- [ ] CHANGELOG.md [Unreleased] updated; README/docs if CLI changed
- [ ] Local-first invariants kept: no telemetry/accounts/runtime deps,
      nothing applied without Accept, cloud AI opt-in by name only
- [ ] No secrets, private baselines, or model binaries committed
