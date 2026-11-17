# CodeGuardian: production readiness and deployment policy

**Status: REVIEW-ONLY CANDIDATE — NOT APPROVED FOR PRODUCTION.**

CodeGuardian has demonstrated a real Jenkins -> SonarQube -> LLM -> Maven
workflow against Apache Commons Compress 1.28.0. This establishes a working
integration, **not** safe autonomous code repair. In Jenkins #7, 35/398 real
Java issues were attempted and six model proposals were accepted. Four
compiled; three of those **failed existing JUnit tests** in an independent
follow-up, and the fourth had no matching test class. No model-generated fix
has yet been proven functionally sound end to end in this experiment.

## Current hardening implemented

The core runtime now supports `CODEGUARDIAN_DEPLOYMENT_MODE=production`.
Production mode is **read-only with respect to pull requests**: it exports
review suggestions but never creates, edits, resolves or deletes Bitbucket
comments. `CODEGUARDIAN_PUBLISH_COMMENTS` is disabled by default even in
development. Explicit publication is limited to development; the production
policy rejects attempts to enable it.

Production preflight requires `CODEGUARDIAN_RESULTS_PATH` and an exact
40-character `CODEGUARDIAN_HEAD_COMMIT` matching the **actual local Git HEAD**,
and an **absolute** output path. Review export is atomically written;
an export error causes the run to fail, rather than silently losing evidence.
Bitbucket/Atlassian endpoints are HTTPS-only and hostname-allowlisted in
production mode. The allowlists default to `api.bitbucket.org` and
`mcp.atlassian.com`; approved corporate hostnames can be configured with
`CODEGUARDIAN_ALLOWED_BITBUCKET_HOSTS` and
`CODEGUARDIAN_ALLOWED_ATLASSIAN_HOSTS`.

For SonarQube, production uses a **direct paginated HTTPS REST client**, not
the demo's `docker run mcp/sonarqube` adapter. Set `SONARQUBE_HOST_URL=https://...`
and allowlist the hostname in `CODEGUARDIAN_ALLOWED_SONAR_HOSTS`. The
credentialed reviewer skips Maven plugins, broad optimization scans and
unauthenticated Pushgateway writes; these need isolated workers.

Source code goes only to loopback Ollama or an allowlisted HTTPS model host
(`CODEGUARDIAN_ALLOWED_MODEL_HOSTS`). External OpenAI transfer requires the
operator attestation `CODEGUARDIAN_EXTERNAL_CODE_TRANSFER_APPROVED=true`
**after** an independent privacy review; the flag itself is not that review.

`scripts/production_gate.py` checks recorded real Sonar issues against the
queued, attempted and proposed keys; the pinned commit; Maven status; exact
source restoration; and independently executed JUnit logs bound to each
proposal. It reports **review-ready** only where the independent evidence
supports it. No gate result authorizes a deployment or bypasses human review.

`Dockerfile.reviewer` defines a separate unprivileged reviewer image with an
explicit base-image digest, UID 10001 and runtime-only dependencies. The
development Docker engine successfully built this image and its no-network,
read-only smoke test passed. These checks do **not** constitute an independent
container security audit or production authorization.

```sh
docker build -f Dockerfile.reviewer -t codeguardian/reviewer-candidate:local .
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --pids-limit 64 --memory 512m --cpus 1 \
  --tmpfs /tmp:rw,nosuid,size=32m codeguardian/reviewer-candidate:local --help
```

Actual review requires a trusted source checkout mounted read-only at
`/workspace`, isolated writable `/out`, a least-privilege Sonar token and
restricted outbound networking to approved HTTPS services. Running the image
without these controls is not a supported production configuration.

The two Jenkins/Sonar experiments from 17 November 2026 remain immutable.
Running the gate on Jenkins #7 **must return exit code 2 (blocked), with zero
review-ready patches**. That negative control is checked in the new GitHub
Actions workflow.

## How to operate the restricted mode

Run the agent from a **separately isolated checkout of the target repository**.
The repository and the `--file` PR input must come from an authenticated,
trusted CI integration; do not accept arbitrary filesystem paths or forks as
privileged build jobs. The commands below show the policy, not a production
server deployment:

```powershell
$env:CODEGUARDIAN_DEPLOYMENT_MODE = 'production'
$env:CODEGUARDIAN_PUBLISH_COMMENTS = 'false'
$env:CODEGUARDIAN_HEAD_COMMIT = (git rev-parse HEAD).Trim()
$env:CODEGUARDIAN_RESULTS_PATH = (Join-Path $PWD 'results\codeguardian-review.json')
$env:CODEGUARDIAN_LLM_PROVIDER = 'ollama'
$env:OLLAMA_BASE_URL = 'http://127.0.0.1:11434'
$env:SONARQUBE_HOST_URL = 'https://your-sonar-endpoint.example'
$env:CODEGUARDIAN_ALLOWED_SONAR_HOSTS = 'your-sonar-endpoint.example'
python C:\path\to\CodeGuardian\codeguardian-core\agent.py --file data.json
```

Supply SonarQube and model credentials from a secret manager on the CI agent.
No Bitbucket write token or Atlassian write credentials are required for this
review-only mode. Do **not** supply them to the agent's build container.

For the existing real experiment, run the independent quality gate:

```powershell
python scripts/production_gate.py `
  docs/realworld-demo/local-e2e/runs/codeguardian-apache-local-e2e-7 `
  --expected-commit 852d9c23b94127feafc1649d9c7f13d4df338845 `
  --output results/production-gate-7.json
```

Exit `0` means all proposals have adequate evidence for **human review only**;
`2` means at least one blocker; `3` means malformed or missing evidence. There
is intentionally **no** command to auto-merge or deploy model-generated code.

The experimental `codeguardian-infra/compose.yaml` is **local-only**. Its
published ports bind to `127.0.0.1`; to start Grafana, the operator must set
`GRAFANA_ADMIN_PASSWORD` to a non-default secret. Its Jenkins Docker socket,
local SonarQube configuration and Docker CLI privileges are explicitly NOT
acceptable in a shared or exposed production environment. Do not expose
these services by simply changing the bound IP to `0.0.0.0`.

## Mandatory release blockers (Go / No-Go)

| Area | Required evidence before enabling a production service | Current state |
| --- | --- | --- |
| Correctness | Every promotable patch: independent compilation, nonzero focused JUnit count, **full project test suite**, integration checks, rollback and authenticated human approval | BLOCKED: 3 regressions and 1 untested compiler-passing change |
| Model quality | Cross-project evaluation with ground truth, measured acceptance/false-positive rate, cost/latency and comparisons with manual review or competing tools | NOT PERFORMED |
| Build isolation | Ephemeral non-root workers, no host Docker socket, no host paths or writable repository secrets, CPU/memory/network limits; treat Maven and generated code as untrusted | NOT VERIFIED; local demo remains privileged |
| CI identity and access | Jenkins SSO/RBAC, mandatory MFA, protected branches, trusted Jenkinsfile, signed or immutable agent revisions, review role separation | NOT VERIFIED |
| Secrets and transport | Secret manager, least-privilege scoped tokens, rotation, TLS for SonarQube/model/monitoring endpoints, network egress allowlist | NOT VERIFIED |
| Supply chain | SBOM, complete transitive dependency lock with integrity hashes, image digests, GitHub Actions pinning, passing vulnerability/license audit | PARTIAL: direct runtime dependencies pinned; full lock/audit still pending |
| Reliability | Multi-user concurrency, retries/idempotency, interrupted-run recovery, load tests and alerting, backups and tested disaster recovery | PARTIAL: review checkpoints; operational tests pending |
| Privacy | Policy for source-code transfer to a provider, tenant isolation, secret scanning/redaction, data retention and deletion | NOT VERIFIED |
| Operational rollout | Authenticated staging deployment, real PR test under least privileges, observability/alerts, failure injection, rollback drill, operations ownership and runbook | NOT DONE |

**Release policy: NO-GO until every row is satisfied with independently
reviewable evidence.** Passing `pytest`, the CI workflow or the gate is a
necessary but insufficient condition. An LLM suggestion is not a verified
correction merely because CodeGuardian accepted its schema or Maven compiled.

## Quality and security CI

`.github/workflows/codeguardian-quality-gates.yml` is configured to run
unit/integration tests, inspect package compatibility, check the historical
negative-control gate, and execute `pip-audit`. This workflow has **not been
executed on a remote GitHub runner** in the local-only branch. Review the
results and pin the Actions themselves by audited commit SHA before a formal
release. Runtime dependencies have exact direct-version pins but do **not**
yet have complete transitive hash locking; treat the supply-chain gate as open.

`docs/realworld-demo/Jenkinsfile` is a **template**, not a trusted production
pipeline. It now defaults to review-only, uses minimum required tokens and
requires an approved immutable CodeGuardian commit SHA. It intentionally
refuses to execute until the operator supplies an approved commit. Do not
enable untrusted PR Jenkinsfile execution or reuse the local demo credentials.

## Incident, rollback and audit expectations

Stop new reviews when a model, SonarQube or Maven worker fails repeatedly;
preserve the original Sonar issue key, agent/model version, context hash,
git commit, request identifiers and verification logs without exposing
credentials. Quarantine failed proposals; do not retry endlessly or reuse
cached results across different commits/models. For a failed source restore,
terminate the worker and recreate its checkout from the trusted commit.
Respond to infrastructure outages by disabling submissions, keeping the
checkpoint read-only, alerting the operator and restoring from a tested
backup. Never attempt to recover a partially patched worktree in place.

Before opening access to another organization or customer, obtain an external
security review (including prompt-injection, file traversal, source-code
exfiltration and CI supply-chain threats), document personal-data retention
and assign an accountable maintainer. Nothing in the current experiment
constitutes authorization to process third-party proprietary repositories.
