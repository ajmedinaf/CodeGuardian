# CodeGuardian Technical Showcase — architecture source

The editable diagram in architecture.mmd is the source of truth for the showcase's conceptual system topology. A web adaptation appears in showcase/index.html with interactive, keyboard-accessible component descriptions.

The language-model adapter is shown **inside the CodeGuardian agent's boundary**, because the Python agent manages context selection, batching, model invocation, proposal parsing, validation, review export and comment synchronization. The OpenAI API or Ollama runtime is represented as a selectable model service connected to the internal adapter. External infrastructure also includes Bitbucket, Jenkins, SonarQube and the metrics stack. Model invocation and its control flow remain within the agent's responsibility.

The arrows distinguish the normal cache-miss path from reuse of a matching cached batch. A cached answer is still gated by proposal applicability/validation. The diagram is conceptual: it describes implemented code responsibilities and does not constitute a live deployment or execution trace.

Sources to verify architectural claims:

- codeguardian-core/codeguardian/ai.py, llm.py and performance.py — invocation, caching, adapters.
- codeguardian-core/codeguardian/validation.py and patching.py — replacement validation.
- codeguardian-core/codeguardian/results_export.py and report_html.py — export contract.
- codeguardian-core/codeguardian/comments.py and bitbucket.py — review comments.
- codeguardian-core/codeguardian/metrics.py — execution metric definitions.
- codeguardian-core/codeguardian/runtime.py — overall execution flow.

Render the .mmd file with any Mermaid-compatible renderer. The website renders its own self-contained accessible diagram and does not depend on a Mermaid CDN.
