# CodeGuardian — Commercial review and isolated verification

CodeGuardian v1.0.0rc3 connects **SonarQube → pinned Git checkout → AI →
bounded line/function proposal → auditable JSON → isolated compilation/tests**.
The reviewer never executes target code; its separately invoked verifier uses
temporary tracked-file copies in restricted Docker workers. Neither component
edits the original checkout, creates PRs, merges or authorizes deployment.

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

## Verify proposals in isolated Docker (rc3)

Install the same Python package on a **trusted host with a local Docker daemon**,
and run the verification entrypoint separately, **without Sonar/OpenAI tokens**:

```bash
codeguardian-verify --repository /repo/project --report /secure/review.json \
  --output /secure/proof.json --language java \
  --image maven:3.9-eclipse-temurin-21 --maven-cache-volume my-curated-maven-cache
```

For Python projects that use standard-library `unittest` under a tracked
`tests/` directory, use `--language python --image python:3.11-slim-bookworm`
(and omit the Maven cache option). Python dependencies must already exist in
the selected trusted image. A specialized image is required for projects using
`pytest` or frameworks not available in the default image.

The verifier requires all the following:

- A clean Git checkout with the same full SHA as the original review; report
  scope, original bytes, source SHA, replacement SHA and unified diff are
  recomputed and checked **before Docker starts**.
- A **locally installed, trusted build image** (resolved to its immutable
  SHA-256 ID; Docker pulls and remote Docker contexts are disabled). Choose an image with the correct
  language, JDK and build/test toolchain.
- **Offline dependencies preseeded** into the image, or for Maven an explicitly
  curated Docker volume containing only the repository artifact cache
  (not `settings.xml`, tokens or other credentials). No network is enabled in
  the worker. Missing dependencies block verification, not silently download.
- A real, passing **baseline** compile and test run before any candidate,
  followed by independent compile/test runs for each suggestion. A successful
  command with zero executed tests is **not** accepted. Candidate runs must
  not reduce the baseline test count or increase the number of skipped tests.

The verifier enforces non-root UID 10001, a read-only container root,
no network, dropped capabilities, no new privileges, PID/CPU/memory/time
limits and a private writable copy of tracked files. The original Git tree and
the Docker socket are **never mounted into the worker**. The host-side verifier
needs Docker permissions; do not run the supervisor in a privileged CI job
that also holds production secrets. Docker isolation is not a substitute for
VM-grade isolation when processing hostile third-party repositories.

The JSON proof records image identity, baseline status, per-candidate outcomes,
test counts, and bounded logs alongside the proof. Exit codes:
`0=all candidates passed real tests`, `2=not validated`,
`3=invalid input/environment failure before a proof`. These verdicts
document compatibility with available tests, **not semantic correctness**.
Automatic merging and deployment remain disabled.
CodeGuardian pins its own review to Git HEAD and the verifier enforces that
same SHA; it does **not yet** prove that a live SonarQube analysis was produced
from that exact revision. Your CI must enforce that relationship before
accepting remediation proposals from a live scan.

### Multiline and whole-function review (rc2+)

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
are preserved by conservative lexical checks; **Java compilation and
functional tests require the separate verifier**. Proposals can still be
semantically wrong despite passing static validation. No source files are
changed, and no automatic PR/merge/deployment is authorized.

## Architecture

```text
SonarQube REST + clean Git → CodeGuardian review (service.py, model.py, cli.py)
                                         ↓
                               JSON report + diff
                                         ↓
                  credential-free verifier supervisor
                                          ↓
                  isolated Docker baseline + candidate
                                          ↓
                         JSON proof + human approval
```

Only three review modules, one isolated verification module and two separate
commands; one non-root review image, essential tests and a real E2E example.
No embedded Jenkins/Bitbucket/MCP, database or observability server. The
reviewer does not require Docker access.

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
For new production-style verification, use `codeguardian-verify` rather than
`demo.py prove`. The latter is a historical E2E demonstration and does not
enforce the new Docker worker isolation.

| Recorded result | Benefit / limit |
| --- | --- |
| **New rc3 isolated verifier (17 November 2026):** Apache original and historical #5 model patch compiled independently in credential-free, offline Docker; both ran **4,132 JUnit tests, 0 failures, 0 errors, 30 skipped** | New end-to-end validation of the commercial verifier; evidence in `examples/apache-commons-compress/evidence/rc3-isolated/`. This reuses a real historical model proposal; **not** new inference or proof of autonomous correctness |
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
