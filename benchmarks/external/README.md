# External benchmark: CodeGuardian vs Semgrep

Scans three real, pinned repositories (Django, Express, Gin) with both
tools and records what each one reports. There is no shared ground truth
for these repositories, so this benchmark does **not** measure recall and
does not declare a winner. It measures finding counts by repo/rule/
severity/area, scan time, location overlap, and — from a hand-classified
stratified sample — how often a finding is a real, actionable weakness
versus an intentional pattern or a false positive.

Full methodology, results and limits: [`docs/benchmark.md`](../../docs/benchmark.md).

## Reproduce

```bash
python3 -m venv /tmp/cg-bench-venv
/tmp/cg-bench-venv/bin/pip install semgrep
python3 benchmarks/external/run_external.py
```

The corpus is cloned shallow at pinned commits into `/tmp/cg-bench-corpus`
(override with `--workdir`) and is only scanned, never executed. Semgrep
runs the public registry pack `p/security-audit`; the script downloads the
exact pack YAML, records its SHA-256 and rule count, and scans with that
file, because the registry pack is rolling and unversioned.

Outputs in `results/`:

- `summary.json` — versions, commits, counts, timings, overlap, and the
  classification aggregates.
- `findings.json` — every finding from both tools, normalised.
- `sample.json` — the deterministic stratified sample (48 per tool,
  round-robin over repo × rule strata, seed in `summary.json`) with
  ±4 lines of context per finding.
- `classification-template.csv` — the sample as a table to classify.

`classification.csv` (this directory) is the hand classification of that
sample: `real`, `intentional` or `false_positive`, with a one-line reason
per finding. Re-running the script recomputes the aggregates from it.
`--reuse-findings` rebuilds summary and sample from the committed
`findings.json` without re-scanning (the corpus must still exist for
context lines).
