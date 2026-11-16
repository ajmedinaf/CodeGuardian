# Apache Commons Compress: CodeGuardian validation evidence

This directory contains recorded outputs from a **real CodeGuardian validation
run** over the unmodified Apache Commons Compress 1.28.0 release. The proposed
change is a deliberately authored showcase scenario. **No SonarQube finding or
LLM-generated fix is claimed.** The demonstration does not deploy Jenkins or
Bitbucket, and it does not modify the Apache checkout.

## Reproduce

From the CodeGuardian repository root, with Python dependencies installed:

```powershell
.\.venv\Scripts\python.exe scripts\showcase_demo.py
.\.venv\Scripts\python.exe -m pytest -q codeguardian-core\tests\componente\test_showcase_demo.py
```

The script clones the release into `.showcase_tmp/commons-compress` if the
checkout is missing. For an offline rerun using an existing checkout, use
`--no-clone`. Its default output directory is
`docs/showcase/evidence`. `--infer` additionally requests a bounded
25-second Ollama schema-probe call, if a local Ollama model is installed.
This probe is classified separately from the human-authored scenario.

## Target provenance

| Item | Verified identity |
| --- | --- |
| Original project | [apache/commons-compress](https://github.com/apache/commons-compress) |
| Release | `rel/commons-compress-1.28.0` |
| Annotated Git tag object | `d77a0630c5804303d9da34b4fc02478a8cd779de` |
| Git commit | `852d9c23b94127feafc1649d9c7f13d4df338845` |
| Examined source | `src/main/java/org/apache/commons/compress/archivers/zip/ZipArchiveInputStream.java:473` |
| Method | `closeEntry()` |

The script checks both Git identities, refuses a dirty tracked checkout,
computes the SHA-256 of the source file before and after validation and fails
if the source changes. At this release, the checkout has 408 production Java
source files and 233 Java test files.

## Evidence artifacts

| File | Contents |
| --- | --- |
| [demo-summary.json](demo-summary.json) | Machine-readable provenance, measured checks and external-service status |
| [demo-results.json](demo-results.json) | Actual CodeGuardian production results-export format, with `showcase_scenario` source classification |
| [demo-report.html](demo-report.html) | Self-contained offline report with results, limitations and side-by-side code |
| [ollama-inference.json](ollama-inference.json) | Earlier successful schema-only local Ollama inference, exact model digest, source prompt, elapsed time and token counts |
| [ollama-proposal.json](ollama-proposal.json) | One actual local model-generated correction proposal, its manual diagnostic provenance, raw parsed response, token usage and CodeGuardian validation |
| [ollama-proposal.html](ollama-proposal.html) | Standalone visual evidence of the actual model-produced candidate versus unchanged upstream source |

The recorded validation run exercised these real CodeGuardian functions:
`codeguardian.text.resolve_scope`,
`codeguardian.text.get_code_context`,
`codeguardian.validation.normalize_issues`,
`codeguardian.validation.filter_valid_issues`,
`codeguardian.validation.validate_issue` and
`codeguardian.results_export.build_results_export`.

The four deliberate scenarios check acceptance of a source-matching replacement
and rejection of a stale original-code range, a wildcard Java import and an
identical original/proposed block. All four checks returned their expected
outcomes on the recorded run. The accepted patch is an example of the validation
contract; these checks alone **do not establish Java compile success, test
passing, semantic equivalence or the existence of a real static-analysis finding**.

## Real local execution observations

The original validation execution on 16 November 2026 verified commit
`852d9c23b94127feafc1649d9c7f13d4df338845`, observed **4/4 expected
validation outcomes**, produced one controlled scenario result and verified the
upstream source SHA-256 was unchanged. At the time of that first check,
the workstation had only two 22 GB Qwen models, so the validation-only demo
did not execute local inference. A separate, successful 3B inference was
later recorded in the section below. Maven CLI was unavailable, so
**compilation was not performed**.

These statements describe this individual execution. Re-run the script to
measure the current environment; generated timestamps and local availability
can differ.

## Local inference with Ollama: measured attempt (16 November 2026)

`scripts/showcase_infer.py` exercises the production
`codeguardian.llm.generate_review` function with the real lines **471–486**
of `ZipArchiveInputStream.java` from the same verified Apache commit. It
forces the local Ollama endpoint and explicitly disables cloud inference.
The submitted prompt and instructions are recorded verbatim in
[`ollama-inference.json`](ollama-inference.json). Any future model response
will be saved under `inference.response_parsed` as an actual schema-parsed
`IssueBatchDecision`, separate from the manually authored
`demo-results.json`. The script does not send data to OpenAI or any paid API.

**Successful reproduction (CPU-only local Ollama):** the recorded run used
an isolated local Ollama server on port 11435. If that server is no longer
running, start one in a separate PowerShell terminal with:

```powershell
$env:OLLAMA_HOST = "127.0.0.1:11435"
$env:OLLAMA_VULKAN = "false"
$env:OLLAMA_LLM_LIBRARY = "cpu_avx2"
$env:CUDA_VISIBLE_DEVICES = "-1"
$env:HIP_VISIBLE_DEVICES = "-1"
$env:ROCR_VISIBLE_DEVICES = "-1"
ollama serve
```

In the CodeGuardian repository root in a second terminal, run:

```powershell
$env:OLLAMA_HOST = "127.0.0.1:11435"
$env:OLLAMA_BASE_URL = "http://127.0.0.1:11435"
.\.venv\Scripts\python.exe scripts\showcase_infer.py --no-pull --inference-timeout 90
```

On a machine where the model is absent, omit `--no-pull`. The script
then makes **at most one** `ollama pull qwen2.5-coder:3b` request with a
240-second limit (configurable via `--pull-timeout`) and records download
failures as blockers.

The one observed model download **succeeded** in **22.727 seconds**:

| Field | Observation |
| --- | --- |
| Model | `qwen2.5-coder:3b` |
| Local Ollama digest | `f72c60cabf6237b07f6e632b2c48d533cef25eda2efbd34bed21c5e9c01e6225` |
| Downloaded model size | 1,929,912,626 bytes (1.9 GB decimal) |
| Successful inference endpoint | `http://127.0.0.1:11435` (separate CPU-only service) |
| Source commit | `852d9c23b94127feafc1649d9c7f13d4df338845` |
| Source file unchanged | Yes; before and after SHA-256 match |

**Actual local inference succeeded through CodeGuardian's production adapter**
using the isolated CPU-only server. The model returned this
schema-valid `IssueBatchDecision`, recorded exactly as parsed by the adapter:

```json
{"issues": []}
```

| Measurement | Actual result |
| --- | --- |
| Call | `codeguardian.llm.generate_review` |
| Schema | `codeguardian.models.IssueBatchDecision` (validated) |
| Wall time | **4.273 seconds** |
| Prompt tokens | **435** |
| Generated tokens | **8** |
| Total tokens | **443** |
| Configuration | `num_gpu=0`, `num_ctx=1024`, `num_predict=128`, `temperature=0` |
| Issues returned | **0** |
| Paid APIs | None |

The zero-issue response is a valid outcome of the conservative review prompt.
It proves that the real local model executed and CodeGuardian's strict
response-schema parsing succeeded, but **does not demonstrate a generated
fix, semantic correctness or a SonarQube detection**.

The original Ollama service on port 11434 had a runner issue. Before the
successful isolated CPU execution, these diagnostic attempts failed:

1. The real `generate_review` call after downloading the model, with a
   120-second request timeout, ended with `AgentExecutionError` after
   **120.077 seconds**.
2. A diagnostic direct call to local `/api/chat` with CPU execution forced
   (`num_gpu:0`, 1024-token context, 96 maximum output tokens) ended with
   `httpx.ReadTimeout` after **35.07 seconds**.
3. A subsequent call through **`codeguardian.llm.generate_review`** with CPU
   forced (`OLLAMA_NUM_GPU=0`, context 1024, maximum 128 output tokens)
   ended with `AgentExecutionError` after **60.071 seconds** (60-second
   request timeout).

Those timeouts produced no tokens or model responses and should not be
interpreted as zero-token generations. The current
[`ollama-inference.json`](ollama-inference.json) contains the **successful**
CPU server result, exact prompt, source SHA-256, model digest, token counts,
schema-valid parsed response and measured latency. It does not attribute
any manually constructed example to Ollama or SonarQube.

## Actual model-generated proposal from a controlled diagnostic

A separate, bounded demonstrator, [`scripts/showcase_model_proposal.py`](../../../scripts/showcase_model_proposal.py),
produced **one genuine proposal from qwen2.5-coder:3b** on the original
Apache Commons Compress `ZipArchiveInputStream.closeEntry()` line 473.
Its purpose is to demonstrate the distinction between **human-authored input
diagnostics** and **model-generated output**, followed by CodeGuardian's real
applicability validation.

The manually written diagnostic asked the model to improve the context in
the existing Java exception message. This was a **controlled illustrative
request**, not a SonarQube finding and not evidence of an independently
discovered defect. The prompt explicitly requested one replacement of the
real line `throw new IOException("The stream is closed");`, retaining the
`IOException` type and control flow.

The actual schema-parsed model response proposed:

```java
throw new IOException("The stream is closed in the ZIP archive context");
```

No replacement was authored or substituted by the demonstration script.
The [machine-readable record](ollama-proposal.json) contains the exact
`IssueBatchDecision` object parsed from the local model, full system and
user prompts, prompt SHA-256, model digest, code SHA-256 and CodeGuardian
validation decisions. The script labels accepted results with the export
source `ollama_controlled_prompt`, explicitly as a harness-assigned
provenance label.

| Real observation | Result |
| --- | --- |
| Model | `qwen2.5-coder:3b`, digest `f72c60cabf6237b07f6e632b2c48d533cef25eda2efbd34bed21c5e9c01e6225` |
| Provider | Local Ollama on `127.0.0.1:11435`, CPU-only |
| Model calls | **1** (maximum permitted: 2) |
| Measured wall time | **14.290 seconds** |
| Prompt / completion / total tokens | **548 / 198 / 746** |
| Schema validation | `codeguardian.models.IssueBatchDecision` passed |
| Actual CodeGuardian checks | `normalize_issues`, `filter_valid_issues`, `validate_issue` passed |
| Accepted model-generated candidates | **1** |
| Apache source SHA-256 before/after | Same; original source untouched |
| SonarQube issues, paid APIs, published PR comments | None |

To reproduce with the CPU-only Ollama service described in the preceding
section and the already-pinned Apache checkout:

```powershell
$env:OLLAMA_BASE_URL = "http://127.0.0.1:11435"
.\.venv\Scripts\python.exe scripts\showcase_model_proposal.py --timeout 90
```

The script never downloads a model, modifies the Apache source or calls
external service credentials. It accepts **at most two** bounded model
calls, stopping after the first accepted candidate, and records unsuccessful
responses and validation failures rather than fabricating a successful
suggestion. Each run writes
[`ollama-proposal.json`](ollama-proposal.json) and the corresponding
offline [`ollama-proposal.html`](ollama-proposal.html).

CodeGuardian's checks establish that the replacement matches the pinned
source and passes the implemented applicability rules. They **do not prove
Java compilation, functional equivalence or production suitability**.
In particular, a different exception message is observable by code that
inspects exception text. The demonstration has not applied this suggestion
to Apache's repository.
