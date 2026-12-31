# External benchmark: CodeGuardian vs Semgrep

Run on 2026-12-31. Script, raw findings, sample and hand classification:
[`benchmarks/external/`](../benchmarks/external/). Precision/recall on
CodeGuardian's own labelled corpus is a different measurement, in
`benchmarks/run.py`; this page is about real third-party code.

## The short version

On three mature frameworks, neither tool's raw output is a list of
vulnerabilities. Of 48 hand-checked CodeGuardian findings, 6 were real
actionable weaknesses (all six: GitHub Actions pinned to a mutable tag
instead of a commit SHA), 28 were intentional patterns and 14 were false
positives. Of 48 hand-checked Semgrep findings, 0 were real, 27 were
intentional and 21 were false positives. That is mostly a statement about
the corpus — framework internals are full of deliberate `pickle`, raw SQL
construction, `mark_safe` and template machinery — not proof that either
tool is useless on application code. The two tools also barely overlap
(11 of CodeGuardian's 322 findings share a location with a Semgrep
finding), because they cover different ground: CodeGuardian spends a
third of its findings on CI/supply-chain/agent-config rules the Semgrep
pack does not have, and Semgrep spends a third of its findings on
Django-template rules CodeGuardian does not have.

There is no recall number on this page. These repositories have no shared
labelled ground truth, so recall cannot be measured without inventing
one.

## Methodology

Corpus, cloned shallow at pinned commits and only scanned, never executed:

| Repository | Language | Commit | Tracked files |
| --- | --- | --- | --- |
| [django/django](https://github.com/django/django) | Python | `35e539aac40515feacab5a8518b1bb6f41199d2d` | 7,135 |
| [expressjs/express](https://github.com/expressjs/express) | JavaScript | `2b40687138943154feb41dbf378b3c795db54c72` | 223 |
| [gin-gonic/gin](https://github.com/gin-gonic/gin) | Go | `83c3daf63456e7c05774e27678c345cad2f11a8d` | 136 |

Tools, as run:

| Tool | Version | Configuration |
| --- | --- | --- |
| CodeGuardian | 2.0.0, commit `1847dbd2eaf3d24886ae4ac423ad33bc4f459cf7` | `python -m codeguardian scan <repo> --json`, all built-in rules |
| Semgrep | 1.190.0 | Public registry pack `p/security-audit`, 225 rules, pack YAML SHA-256 `ad8026f1e25f3150466cd2c1c0097dac8e0c099c5118d7dcd0eed28cbc0e4bcf`, `--metrics=off -j 2` |

The Semgrep pack is rolling and unversioned upstream, so the script
downloads the exact YAML, hashes it and scans with that file. A different
pack (for example `p/owasp-top-ten`), custom rules or Semgrep's
proprietary analysis would give different numbers; this is one public,
free configuration, chosen because it is what a team would plausibly run
first. CodeQL was not run: it is not installed in the benchmark
environment, and installing the bundle plus building a database per
language was outside the scope and disk budget of this run. That is an
environment limit, not a licensing one — the CodeQL CLI can be run
locally on open-source code without an account — and a CodeQL column
remains future work.

Findings are split into `source` vs `tests` (tests, docs and examples)
with the same path heuristic CodeGuardian itself uses, applied to both
tools. The heuristic is crude: `.github/workflows/tests.yml` counts as
tests, and Django's shipped templates count as source.

## Finding counts

| | Django | Express | Gin | Total | Unique |
| --- | ---: | ---: | ---: | ---: | ---: |
| CodeGuardian | 295 | 3 | 24 | 322 | 322 |
| Semgrep | 465 | 0 | 4 | 469 | 464 |

Semgrep's 469 include 5 exact duplicates (same repo, rule, path and
line); CodeGuardian's 322 are all unique. Semgrep reported scanning
4,423 / 106 / 91 files, with one partial-parsing warning on Django
(`django/views/templates/i18n_catalog.js`). CodeGuardian does not report
a scanned-file count, so no per-file rate is claimed for it.

By area and severity (the severity scales are each tool's own and are
not comparable across rows):

| Tool | Source | Tests/docs/examples | Severity split |
| --- | ---: | ---: | --- |
| CodeGuardian | 162 | 160 | high 43, medium 269, low 10 |
| Semgrep | 434 | 35 | error 4, warning 369, info 96 |

Half of CodeGuardian's findings are in tests and docs; Semgrep's are
concentrated in Django's shipped source, largely its templates and ORM.

Top rules (20 distinct CodeGuardian rules fired, 18 Semgrep rules):

| CodeGuardian | n | Semgrep | n |
| --- | ---: | --- | ---: |
| `py/pickle` | 90 | `custom-expression-as-sql` | 162 |
| `ci/unpinned-action` | 83 | `template-blocktranslate-no-escape` | 86 |
| `py/sql-injection` | 54 | `extends-custom-expression` | 61 |
| `py/open-redirect` | 23 | `avoid-mark-safe` | 50 |
| `py/secret` | 16 | `var-in-href` | 39 |

100 of CodeGuardian's 322 findings (31%) are CI, infrastructure or
agent-configuration rules (`ci/*`, `infra/*`, `agent/*`) that the
Semgrep pack has no equivalent for. About 158 of Semgrep's 469 are
template rules, and 223 are the two ORM custom-expression rules firing
on Django's own query compiler. Comparing the totals 322 vs 469 without
that scope difference would be meaningless.

Express is the quiet case: Semgrep reported nothing, CodeGuardian
reported 3 open-redirect findings, all in `examples/`. Gin: Semgrep
reported 4 findings (2 unique `unsafe` conversions, each duplicated),
CodeGuardian 24, of which 17 are unpinned GitHub Actions and 4 are
`InsecureSkipVerify` in tests.

## Overlap

11 of CodeGuardian's 322 findings (3.4%) have a Semgrep finding in the
same file within 3 lines; 12 of Semgrep's 469 (2.6%) have a CodeGuardian
finding there. Location overlap only — the rule taxonomies differ, so a
shared location does not prove both mean the same weakness, and a
non-shared one does not prove either wrong. What it does show is that
the tools are not substitutes: running one does not approximate running
the other, in either direction. CodeGuardian can import Semgrep SARIF
(`codeguardian . --findings report.sarif`) precisely so both can be
triaged in one place.

## Hand classification of a sample

A deterministic stratified sample of 48 findings per tool (round-robin
over repo × rule strata, so rare rules are represented; seed and sample
in `benchmarks/external/results/`) was classified by hand, reading the
surrounding code, as:

- **real** — the insecure pattern is present and is an actionable
  weakness in context (an attacker or untrusted input can reach it, or
  it is a genuine supply-chain exposure);
- **intentional** — the pattern is present but deliberate and bounded:
  test fixtures and examples, framework APIs whose purpose is the
  pattern, ephemeral CI credentials, permissions a workflow demonstrably
  needs, legitimate RTL marks in locale data;
- **false_positive** — the pattern is not what the rule claims: no
  external control, input already validated or escaped, a constant, a
  non-secret assigned to a variable named `token`, an attribute that is
  in fact quoted.

Raw counts, not just percentages:

| Tool | Real | Intentional | False positive | Sample precision (real only) | Pattern exists (real + intentional) |
| --- | ---: | ---: | ---: | ---: | ---: |
| CodeGuardian | 6 / 48 | 28 / 48 | 14 / 48 | 0.125 (Wilson 95%: 0.059–0.247) | 34 / 48 = 0.708 |
| Semgrep | 0 / 48 | 27 / 48 | 21 / 48 | 0.000 (Wilson 95%: 0.000–0.074) | 27 / 48 = 0.562 |

The sample is stratified, not proportional, so those rates describe the
sample, not the full output. Reweighting each stratum by its share of
the tool's total findings gives a population estimate of real /
intentional / false-positive of 0.258 / 0.558 / 0.184 for CodeGuardian
and 0.000 / 0.590 / 0.410 for Semgrep. The CodeGuardian estimate is
driven by one stratum: `ci/unpinned-action` is 83 of its 322 findings
and all 6 sampled instances were classified real. If your policy accepts
tag-pinned actions, CodeGuardian's real count in this sample is 0 / 48,
same as Semgrep's — the entire precision gap on this corpus is that one
policy judgement.

Examples of each verdict are in
[`classification.csv`](../benchmarks/external/classification.csv), one
line of reasoning per finding. Recurring false-positive shapes:
CodeGuardian flagging redirects to the request's own path, fixed-prefix
redirects with internal ids, and `format_html` (the safe API) as
`mark-safe`; Semgrep flagging `translate` tags with no variables,
quoted attributes as unquoted, passwords that were validated a few lines
above, and imports of XML modules in a file that ships its own defused
parser. Recurring intentional shapes for both: `pickle` in cache
backends and tests, SHA-1 implemented as a database function or used as
a cache key, and the Django ORM constructing SQL internally with
parameters kept separate.

## Timing

Single run, shared 4-core container, wall clock including startup:

| | Django | Express | Gin | Total |
| --- | ---: | ---: | ---: | ---: |
| CodeGuardian | 41.0 s | 1.3 s | 1.1 s | 43.3 s |
| Semgrep | 27.5 s | 6.8 s | 6.6 s | 40.9 s |

Semgrep is faster on the large repo and slower on the small ones, where
its startup and 225-rule pack dominate. These are one run on a loaded
machine, not a timing benchmark; in particular the Django CodeGuardian
time here does not reproduce the roughly 9 s figure in the README, which
was a different commit in a different container, and neither number
should be quoted without its context.

## Limits, stated plainly

- **No ground truth, no recall.** Nothing here says what either tool
  missed. A tool that reported nothing would score perfect precision on
  this methodology.
- **Framework code is not application code.** Django, Express and Gin
  are mature frameworks whose internals deliberately contain the
  patterns being flagged. Precision on a typical business application —
  where `pickle.loads` or `mark_safe` is more likely to be a mistake
  than a design — will differ, in an unknown direction and amount.
- **One reviewer, not blind.** The classification was done by the
  CodeGuardian side, knowing which tool produced each finding, with the
  criteria above. Borderline calls (unpinned actions, cache-backend
  pickle, `help_text|safe`) are recorded per finding so a reader can
  re-judge them; a second independent reviewer would move some counts.
- **Scope asymmetry.** CodeGuardian ran all its rule families including
  CI/agent/infra; Semgrep ran one public pack with no CI rules and
  strong Django-template rules. Counts compare scopes as much as
  quality.
- **Small, skewed corpus.** Three repositories, one per language, and
  Django dominates every total. Express and Gin contribute almost
  nothing to the Semgrep sample (0 and 4 findings).
- **Versions move.** CodeGuardian 2.0.0 at the commit above, Semgrep
  1.190.0 with the pack hash above, corpus at the commits above.
  Re-running later measures something else; the script pins what it can.

## How to read this as a client

Expect triage, whichever tool you run: on code like this, roughly half
to seven-eighths of sampled findings needed a human to say "intentional"
or "not a bug", and that ratio is a property of the codebase as much as
of the tool. The useful questions are whether the findings are cheap to
dismiss in bulk (by rule, by area, by baseline), whether the tool covers
the surfaces you actually have — application code, templates, CI,
agent configuration — and whether what it finds comes with a fix you can
review. On coverage the two tools are complementary here, not ranked:
Semgrep's pack sees Django-template issues CodeGuardian misses,
CodeGuardian sees CI and agent-config issues the pack misses, and
neither found a real application-code vulnerability in the sample
because mature frameworks have few left lying around. Judge both on your
own code, with a baseline, before believing either one's totals —
including these.
