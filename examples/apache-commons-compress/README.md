# Apache Commons Compress: reproducible CodeGuardian case study

This runnable example uses **Apache Commons Compress 1.28.0**, fixed at commit
**852d9c23b94127feafc1649d9c7f13d4df338845**, and a genuine SonarQube
issue recorded by local Jenkins on 16–17 November 2026. The archived JSON and
Maven evidence are copied under **evidence/**; the upstream project is unchanged.

## Run

Requires Python 3.9+. The historical evidence check needs no containers,
credentials, model or network connection:

    python examples/apache-commons-compress/demo.py verify

For a **new model inference** on the historically recorded real SonarQube
finding, first check out the exact Apache revision:

    git clone --branch rel/commons-compress-1.28.0 https://github.com/apache/commons-compress.git apache-commons-compress
    git -C apache-commons-compress rev-parse HEAD

Start Ollama with the **qwen2.5-coder:3b** model and install the CodeGuardian
runtime as described in the repository README. From the repository root, run:

    python examples/apache-commons-compress/demo.py scan --apache-repo ./apache-commons-compress --out ./apache-codeguardian-results.json

This calls the CodeGuardian CLI with an **issues-file** from the original
SonarQube build #5. It invokes a new inference; the results may differ from the
historical ones. You may pass **--ollama-url** and **--model** to select the
running model. This replay uses an archived Sonar API finding. It does not
claim a new Jenkins build or a fresh SonarQube scan.

As of CodeGuardian **1.0.0rc2**, `scan` uses `--scope auto`: when the
Sonar finding is inside a recognizable, bounded Java method, the model receives
and must replace the **whole method** (not just line 845). For this pinned Apache
source, the new reviewer identifies method lines **708–884**. The report
retains the exact original Sonar line, method bounds, Git SHA, original code,
replacement code and a unified diff. `prove` applies new-format proposals
by their verified line interval and patched SHA; historical one-line reports
remain readable. The archived Jenkins/Ollama evidence below predates this
multiline capability and **must not** be described as its model-generated
validation. Compilation and JUnit are still external to the reviewer.

For **real Maven and JUnit verification** of the generated proposals, or of
the historical proposals, provide Java, Maven, Git and resolved dependencies:

    python examples/apache-commons-compress/demo.py prove --apache-repo ./apache-commons-compress --results ./apache-codeguardian-results.json --out ./apache-proof

    python examples/apache-commons-compress/demo.py prove --apache-repo ./apache-commons-compress --results ./examples/apache-commons-compress/evidence/build-7/codeguardian-results.json --out ./apache-historical-proof

The proof command makes a temporary **local clone** of the specified Apache
checkout at the pinned commit. Each suggestion is applied independently, run
through Maven **clean test-compile**, then through an existing matching JUnit class
where available. The source file is restored byte-for-byte. Generated
**proof.json** and Maven logs distinguish compilation failure, JUnit failure
and missing matching tests. Exit status **0** means all suggestions passed
executed matching JUnit tests; **2** means at least one could not be approved.
The historical set is expected to exit 2. No compiled-only patch is classified
as production-approved.

For an additional full-suite check when no matching test class exists, append
**--full-suite**. This executes the real Apache Maven test suite inside the
temporary checkout and records the test count and failures in the proof.

The temporary Git clone isolates source changes, but **does not isolate Maven
process execution**. For untrusted proposals, run the proof inside a disposable
container or VM with restricted privileges, no production credentials and only
the necessary bind mounts. The runner removes ambient credentials and model
provider secrets from Git/Maven child environments; it does not attest to the
contents of Maven plugins, user settings files or downloaded dependencies.

## What the archived results establish

| Evidence | Recorded observation | Limit |
| --- | --- | --- |
| Jenkins #5 (SUCCESS) | Real SonarQube CE SUCCESS; 501 open issues, 398 Java issues, one selected java:S9354 issue in ClassBands.java:845; one Qwen2.5-Coder proposal (Integer.compare), Maven test-compile passed and source restored | No JUnit was run |
| Jenkins #7 (UNSTABLE) | Same pinned Apache commit, 398 eligible Java findings; 35 model attempts, 28 completed, 7 failed; 363 pending; six accepted proposals; four compiled and two did not | Review/compile counts are not verified fixes |
| Independent post-build JUnit audit, 17 November | Three of the four compiling proposals failed existing JUnit; the fourth had no matching test; unmodified Apache baseline passed 93 tests with zero failures/errors | Performed after Jenkins #7, not during its pipeline; no model proposal was functionally proven |

The original #5 Sonar issue key is
**4bfd80cc-c062-4002-9f2f-5b5c14c33ad0** (rule java:S9354). The archived
selection preserves its file, line and API-export metadata. The #5 patch
verification records a successful Maven build and identical source hashes
before and after undo. For #7, the review summary, accepted proposals,
original build compilation record and four SHA-256-checked compiled patches
are kept with a **separate** post-build JUnit audit. The verify command
cross-checks these artifacts.

## New independent inference and compilation, 17 November 2026

An additional genuine Ollama replay is saved in
**evidence/live-ollama-replay.json**. The model was asked to review the same
archived Sonar issue on the exact same clean Apache commit. It returned one
statically accepted suggestion and no rejected replies, proposing
**Integer::compare** as the comparator for NewAttributeBands objects.

The supplementary proof in **evidence/live-proof/proof.json** was produced by
the runnable script inside a disposable Docker container with a read-only
mount of the source checkout. Real Maven compilation rejected this new model
proposal at **ClassBands.java:845**: a NewAttributeBands argument cannot be
converted to an integer. The accompanying Maven log records BUILD FAILURE,
the proof records **COMPILE_FAILED** and a byte-identical restoration, and
the real Apache checkout remained clean.

This is a distinct new inference, separate from both historical Jenkins
builds. It demonstrates that a proposed edit can pass static formatting
checks and still break Java type checking. The Maven/JUnit proof gate must
run before anyone uses a suggested change.

The historical **Integer.compare(arg0.getFlagIndex(), arg1.getFlagIndex())**
proposal also underwent a new independent full-suite run in a disposable
Docker container as an unprivileged user. The evidence at
**evidence/historical5-full-proof-nonroot/** records real Maven compile
**SUCCESS** and Maven JUnit **SUCCESS**: **4,132 tests reported, 29 skipped,
zero failures, zero errors**. The source hashes before and after applying
the patch match the historical Jenkins #5 hash values, and the original
checkout remained unchanged. Passing an existing suite supports
compatibility with those tests; it is not formal semantic equivalence
or authorization for automatic upstream merging.

## rc3 isolated Docker baseline + candidate verification

The commercial verifier is **separate** from the legacy `prove` demonstration.
To replay the historical Jenkins #5 genuine model suggestion as a bounded
177-line method replacement (no new model call), after installing the package:

```bash
python examples/apache-commons-compress/demo.py commercial-verify \
  --apache-repo ./apache-commons-compress --out ./apache-commercial-proof \
  --image maven:3.9-eclipse-temurin-21 \
  --maven-cache-volume my-curated-maven-cache
```

The required Docker image must already exist locally. Maven dependencies
must be available **offline** in a credential-free, prewarmed cache volume;
the test worker has no network access. This command rewraps the archived
model's exact `Integer.compare(...)` proposal with a new Git-pinned
full-method diff and invokes the rc3 supervisor. The supervisor tests both
the original Apache baseline and the independently patched copy, rejecting
missing tests, build failures, wrong hashes or altered Git sources.

**Independent rc3 execution result (17 November 2026):** `VALIDATED`.
The original Apache checkout and its historically proposed `Integer.compare`
replacement each compiled successfully and ran the full JUnit suite:
**4,132 tests, 0 failures, 0 errors, 30 skipped** in each run. The difference
from the 29 skipped tests in the separate earlier proof is due to independently
recorded executions; do not combine those counts. The six archived output
files under `evidence/rc3-isolated/` contain the exact rewrapped review,
verification JSON, baseline compile/JUnit logs and candidate compile/JUnit logs.
The verification JSON binds each log's SHA-256, the original report SHA-256,
the Apache Git SHA and the local Maven image ID. The original checkout is
unchanged and no automatic merge was approved.

Review `review-rewrapped.json`, `verification.json`, and the bounded logs
under `verification-logs/`. A green JUnit suite means only that the model
proposal passed those observed tests. It is **not** a new live inference,
semantic proof, SaaS deployment or automatic merge approval.

These are archived copies of actual local tool outputs, not cryptographically
signed statements. The benefits demonstrated are source-to-finding traceability,
replayable model review, isolated patch validation and detection of proposals
that compile but break existing behavior. They do not establish a defect-fix
rate, performance uplift or correctness of an automatically merged change.
