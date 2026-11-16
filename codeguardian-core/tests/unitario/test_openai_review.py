"""Contract tests for OpenAI review and cache behavior, without network calls."""

from types import SimpleNamespace

import pytest

from codeguardian import ai, llm, performance
from codeguardian.models import AgentExecutionError, AnalysisMetrics, Issue, IssueBatchDecision, PerformanceCandidate


def issue_for(sonar_key: str, code: str = "return 1") -> Issue:
    return Issue(
        sonar_key=sonar_key,
        file="src/service.py",
        target_type="function",
        target_name="sample",
        line=1,
        problem="Example finding",
        severity="MAJOR",
        solution="Example fix",
        original_code=code,
        proposed_code="return 2",
    )


def test_openai_requires_key_without_making_a_request(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    with pytest.raises(AgentExecutionError, match="OPENAI_API_KEY"):
        llm.generate_review("source code", "review instructions")


def test_openai_enforces_schema_and_tracks_usage_without_storing(monkeypatch):
    requests = []
    parsed = IssueBatchDecision(issues=[issue_for("S1")])
    usage = SimpleNamespace(
        input_tokens=130,
        output_tokens=40,
        total_tokens=170,
        input_tokens_details=SimpleNamespace(cached_tokens=90),
    )

    class Responses:
        def parse(self, **kwargs):
            requests.append(kwargs)
            return SimpleNamespace(output_parsed=parsed, status="completed", usage=usage)

    class FakeClient:
        def __init__(self, **kwargs):
            assert kwargs["api_key"] == "fake-test-key"
            self.responses = Responses()

    monkeypatch.setenv("OPENAI_API_KEY", "fake-test-key")
    monkeypatch.setattr(llm, "OpenAI", FakeClient)

    decision, metrics = llm.generate_review("untrusted repository source", "system rules")

    assert decision == parsed
    assert metrics.prompt_tokens == 130
    assert metrics.response_tokens == 40
    assert metrics.cached_tokens == 90
    assert metrics.total_tokens == 170
    assert requests[0]["store"] is False
    assert requests[0]["text_format"] is IssueBatchDecision
    assert requests[0]["input"][0] == {"role": "system", "content": "system rules"}
    assert requests[0]["input"][1]["role"] == "user"


def test_incomplete_openai_response_is_not_accepted(monkeypatch):
    class FakeClient:
        def __init__(self, **kwargs):
            self.responses = SimpleNamespace(
                parse=lambda **_: SimpleNamespace(
                    output_parsed=None,
                    status="incomplete",
                    usage=None,
                )
            )

    monkeypatch.setenv("OPENAI_API_KEY", "fake-test-key")
    monkeypatch.setattr(llm, "OpenAI", FakeClient)
    with pytest.raises(AgentExecutionError, match="incomplete"):
        llm.generate_review("source", "instructions")


def test_static_review_reuses_valid_cache_and_rejects_foreign_keys(monkeypatch):
    cache = {}
    calls = []
    sonar_issue = {
        "sonar_key": "S1",
        "file": "src/service.py",
        "line": 1,
        "scope_kind": "global",
        "code_context": "return 1",
    }

    def fake_review(prompt, instructions):
        calls.append(prompt)
        return (
            IssueBatchDecision(issues=[issue_for("S1"), issue_for("UNRELATED")]),
            AnalysisMetrics(prompt_tokens=100, response_tokens=40, total_tokens=140),
        )

    monkeypatch.setattr(ai, "load_batch_cache", lambda: cache)
    monkeypatch.setattr(ai, "save_batch_cache", lambda data: cache.update(data))
    monkeypatch.setattr(ai, "generate_review", fake_review)
    first = ai.analyze_code_with_openai("test-project", [sonar_issue])
    second = ai.analyze_code_with_openai("test-project", [sonar_issue])

    assert len(calls) == 1
    assert [issue.sonar_key for issue in first.issues] == ["S1"]
    assert [issue.sonar_key for issue in second.issues] == ["S1"]
    assert first.metrics.batch_cache_misses == 1
    assert second.metrics.batch_cache_hits == 1
    assert second.metrics.total_tokens == 0


def test_optimization_rejects_model_output_with_unknown_candidate_key(monkeypatch):
    candidate = PerformanceCandidate(
        file="src/service.py",
        target_type="function",
        target_name="sample",
        start_line=1,
        end_line=1,
        language="python",
        code="return 1",
    )
    bogus = issue_for("OPTIMIZATION:wrong-key")
    bogus.original_complexity = "Time: O(n), Space: O(1)"
    bogus.proposed_complexity = "Time: O(1), Space: O(1)"
    bogus.complexity_justification = "Fewer operations"

    monkeypatch.setenv("CODEGUARDIAN_ENABLE_OPTIMIZATION_REVIEW", "true")
    monkeypatch.setattr(performance, "collect_performance_candidates", lambda: [candidate])
    monkeypatch.setattr(performance, "load_batch_cache", lambda: {})
    monkeypatch.setattr(performance, "save_batch_cache", lambda *_: None)
    monkeypatch.setattr(
        performance,
        "generate_review",
        lambda *_: (IssueBatchDecision(issues=[bogus]), AnalysisMetrics()),
    )

    decision = performance.analyze_performance("test-project")

    assert decision.issues == []
    assert decision.metrics.performance_candidates == 1
    assert decision.metrics.performance_suggestions == 0
