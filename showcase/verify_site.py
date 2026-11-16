"""Offline structural checks for the standalone CodeGuardian showcase."""

import json
from html.parser import HTMLParser
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INDEX = ROOT / "showcase" / "index.html"


class SiteParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = []
        self.arch_nodes = set()
        self.steps = set()
        self.scripts = 0
        self.styles = 0
        self.remote_dependencies = []

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if "id" in data:
            assert data["id"] not in self.ids, "Duplicate HTML id: " + data["id"]
            self.ids.add(data["id"])
        if tag == "a":
            self.links.append(data.get("href", ""))
        if tag == "button":
            if "data-arch" in data:
                self.arch_nodes.add(data["data-arch"])
            if "data-step" in data:
                self.steps.add(data["data-step"])
        if tag == "script":
            self.scripts += 1
            if data.get("src"):
                self.remote_dependencies.append(data["src"])
        if tag == "style":
            self.styles += 1
        if tag == "link" and data.get("rel") in ("stylesheet", "preload", "modulepreload"):
            self.remote_dependencies.append(data.get("href", ""))


def main():
    page = INDEX.read_text(encoding="utf-8")
    parser = SiteParser()
    parser.feed(page)
    assert parser.scripts == 1 and parser.styles == 1, "Expected inline CSS and JS"
    assert not parser.remote_dependencies, "Remote frontend dependency found"
    assert len(parser.arch_nodes) == 12, "Expected 12 selectable architecture components"
    assert parser.steps == set(str(n) for n in range(6)), "Expected six walkthrough steps"
    for ident in (
        "architecture", "flow", "case-study", "evidence", "run",
        "archDetailTitle", "flowPlay", "caseAccept", "evidenceFile",
        "evidenceProvenance", "evidenceSuggestions", "sourceLed",
        "liveInference", "inferenceLatency", "inferenceIssueCount",
        "inferencePromptTokens", "inferenceCompletionTokens", "evidenceTokens",
        "modelProposal", "proposalBefore", "proposalAfter", "proposalStatus",
        "proposalPrompt", "proposalAccepted", "proposalTokens", "proposalLatency",
        "caseFixture", "caseConcept", "caseReal",
    ):
        assert ident in parser.ids, "Missing required element: " + ident
    for link in parser.links:
        if link.startswith("#"):
            assert link[1:] in parser.ids, "Broken anchor: " + link
        elif link.startswith("../"):
            assert (INDEX.parent / link).exists(), "Broken repository reference: " + link
    for phrase in (
        "ILLUSTRATIVE ONLY", "SCRIPTED WALKTHROUGH",
        "TEST FIXTURE / MOCK LLM", "does not independently verify",
        "does not prove semantic correctness", "aria-live",
        "prefers-reduced-motion", "batch_cache_hits", "sourceLed",
        "CodeGuardian agent", "LLM adapter inside agent",
        "REAL LOCAL OLLAMA", "EMPTY ISSUES LIST",
        "ollama-inference.json", "ollama-proposal.json",
        "manually_authored_diagnostic_model_generated_proposal", "MODEL STUB",
    ):
        assert phrase.lower() in page.lower(), "Missing contract/provenance text: " + phrase
    assert (ROOT / "docs" / "showcase" / "architecture" / "architecture.mmd").exists()
    inference_json = ROOT / "docs" / "showcase" / "evidence" / "ollama-inference.json"
    if inference_json.exists():
        evidence = json.loads(inference_json.read_text(encoding="utf-8"))
        inference = evidence.get("inference", {})
        usage = inference.get("token_usage", {})
        assert evidence.get("status") == "completed"
        assert evidence.get("run_type") == "live_local_ollama_through_codeguardian_llm_generate_review"
        assert inference.get("validated_schema") == "codeguardian.models.IssueBatchDecision"
        assert usage["prompt"] + usage["completion"] == usage["total"]
        assert inference["issue_count"] == len(inference["response_parsed"]["issues"])
        assert evidence["source"]["sha256_before"] == evidence["source"]["sha256_after"]
    model_proposal_json = ROOT / "docs" / "showcase" / "evidence" / "ollama-proposal.json"
    if model_proposal_json.exists():
        evidence = json.loads(model_proposal_json.read_text(encoding="utf-8"))
        assert evidence["status"] == "validated_model_proposal"
        assert evidence["classification"] == "manually_authored_diagnostic_model_generated_proposal"
        assert evidence["sonarqube_analysis_performed"] is False
        assert evidence["sonarqube_issues"] == 0
        assert evidence["source"]["unchanged"] is True
        assert evidence["source"]["sha256_before"] == evidence["source"]["sha256_after"]
        calls = evidence["llm"]["calls"]
        assert len(calls) == 1 and calls[0]["completed"]
        tokens = calls[0]["tokens"]
        assert tokens["prompt"] + tokens["completion"] == tokens["total"]
        model_issues = calls[0]["model_response"]["issues"]
        accepted = evidence["accepted_results"]["suggestions"]
        assert len(model_issues) == 1 and len(accepted) == 1
        assert model_issues[0]["original_code"] != model_issues[0]["proposed_code"]
        assert model_issues[0]["proposed_code"] == accepted[0]["proposed_code"]
        assert evidence["validation"]["accepted_count"] == 1
        assert evidence["validation"]["observations"][0]["production_validation_called"]
    print(
        "PASS: inline site, 12 architecture nodes, 6 steps, Ollama inference, "
        "controlled model-generated proposal provenance, responsive/accessibility hooks, local links."
    )


if __name__ == "__main__":
    main()
