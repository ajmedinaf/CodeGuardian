# CodeGuardian — Commercial review-only CLI

CodeGuardian v1.0.0rc2 connects **SonarQube → clean Git checkout → AI →
bounded line/function proposal → auditable JSON**. It never modifies source,
executes project code, publishes comments or authorizes deployment.

## Install

```bash
python -m pip install ./codeguardian-core
export SONAR_TOKEN='...scoped token...'
codeguardian --repository /repo/project --project sonar-key \
  --sonar-url https://sonar.example.org --sonar-hosts sonar.example.org \
  --output /secure/review.json --provider ollama --model qwen2.5-coder:3b \
  --ollama-url http://127.0.0.1:11434 --max-issues 3
```

On Windows set `$env:SONAR_TOKEN`. Exit codes: 0=review complete without
rejections, 2=some candidates rejected, 3=fail-closed error. Exit 0 does not
mean tested or approved. OpenAI needs explicit `--allow-external-code` plus
`OPENAI_API_KEY` after authorizing proprietary source transfer.

### Multiline and whole-function review (rc2)

`--scope auto` (default) sends the smallest enclosing Python function or
recognizable Java method/constructor to the model, **including its complete
body**, when it fits the bounded budget (up to 180 lines / 16,000 characters).
For ambiguous or oversized functions, `auto` falls back to a single-line
proposal. Choose `--scope function` to **reject** those cases instead, or
`--scope line` for the original fast, one-line behavior.

The source file, Git commit, original Sonar line, and function interval are
determined by CodeGuardian, never the model. The JSON includes `scope_kind`,
`start_line`, `end_line`, complete original/replacement code, and a unified
diff. For Python, the patched file must parse and keep the function's name,
arguments and return annotation. For Java, method signature and boundaries
are preserved by conservative lexical checks; **Java compilation and all
functional tests remain external responsibilities**. Proposals can still be
semantically wrong despite passing static validation. No source files are
changed, and no automatic PR/merge/deployment is authorized.

## Architecture

```text
SonarQube REST + clean Git → CodeGuardian (service.py, model.py, cli.py)
                                         ↓
                               JSON report + diff
                                         ↓
                        isolated CI + human approval
```

Only three runtime modules, one CLI, one non-root Docker image, essential
tests and a real E2E example. No embedded Jenkins/Bitbucket/MCP, database,
Docker socket or observability server.

## End-to-end on a real project

Apache Commons Compress 1.28.0, pinned Git SHA
`852d9c23b94127feafc1649d9c7f13d4df338845`:

```bash
python examples/apache-commons-compress/demo.py verify
python examples/apache-commons-compress/demo.py scan --apache-repo /repo/commons-compress --out /tmp/review.json
python examples/apache-commons-compress/demo.py prove --apache-repo /repo/commons-compress --results /tmp/review.json --out /tmp/proof
```

`verify` checks genuine archived Jenkins/Sonar/Ollama evidence offline;
`scan` runs new inference on a *historical* Sonar issue, not a new scan.
`prove` tests disposable clones using Maven/JUnit; run it only in a separate,
credential-free build worker. See [the full Apache proof](examples/apache-commons-compress/README.md).

| Recorded result | Benefit / limit |
| --- | --- |
| Jenkins #5: 501 real issues, 398 Java; one `java:S9354` proposal compiled, original SHA restored | Real traceable, reversible review; JUnit was not run |
| Independent post-Jenkins #5 proof of the same model patch: Maven compiled; **4,132 JUnit tests run, 0 failures/errors, 29 skipped**; original restored | Real positive full-suite example; performed later, outside Jenkins #5; no automatic merge |
| Jenkins #7: 35/398 attempted; six suggestions accepted, four compiled, two failed | Compilation identifies some invalid proposals |
| Later JUnit: three compiling patches failed, fourth had no matching test; baseline 93 JUnit passed | Compilation alone is not correctness; tests prevent regressions |
| Fresh separate Ollama inference on the real `java:S9354` finding proposed `Integer::compare`; Maven compile failed | Real negative case demonstrates blocking of invalid generated edits |

Demonstrated: bounded source review, a successful independent full-suite
validation, traceability, reversible proposals and explicit rejection.
**Not demonstrated**: automatic correct
fixes, ROI, time savings or production-hosted tenancy. External rollout
requires RBAC, isolated CI, secrets protection, dependency locks, staging,
recovery and independent security review. Old academic artifacts remain in
Git history, not in this commercial source tree.
