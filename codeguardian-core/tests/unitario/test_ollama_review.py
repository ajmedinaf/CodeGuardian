"""Offline tests for local structured AI reviews and backend isolation."""

import json
from types import SimpleNamespace

import httpx
import pytest

from codeguardian import ai, llm, performance
from codeguardian.diagnostics import print_model_diagnostics
from codeguardian.models import AgentExecutionError, IssueBatchDecision, PerformanceCandidate


def test_ollama_structured_response_and_token_usage(monkeypatch):
    payloads = []

    class Client:
        def __init__(self, **kwargs):
            assert kwargs["trust_env"] is False
        def __enter__(self):
            return self
        def __exit__(self, *_):
            pass
        def post(self, url, json):
            payloads.append((url, json))
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {
                    "done": True,
                    "done_reason": "stop",
                    "message": {"content": '{"issues": []}'},
                    "prompt_eval_count": 75,
                    "eval_count": 22,
                },
            )

    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "ollama")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(llm.httpx, "Client", Client)
    decision, usage = llm.generate_review("source context", "review rules")

    assert decision == IssueBatchDecision(issues=[])
    assert (usage.prompt_tokens, usage.response_tokens, usage.total_tokens) == (75, 22, 97)
    url, data = payloads[0]
    assert url.endswith("/api/chat")
    assert data["stream"] is False
    assert data["think"] is False
    assert data["format"] == IssueBatchDecision.model_json_schema()
    assert data["messages"][0]["role"] == "system"
    assert data["options"]["temperature"] == 0
    assert data["model"] == llm.OLLAMA_MODEL


def test_ollama_cpu_fallback_sends_num_gpu_zero(monkeypatch):
    seen = {}

    class Client:
        def __init__(self, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *_):
            pass
        def post(self, _endpoint, *, json):
            seen.update(json)
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {
                    "done": True,
                    "done_reason": "stop",
                    "message": {"content": '{"issues":[]}'},
                    "prompt_eval_count": 5,
                    "eval_count": 8,
                },
            )

    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_NUM_GPU", "0")
    monkeypatch.setattr(llm.httpx, "Client", Client)
    decision, metrics = llm.generate_review("context", "instructions")
    assert decision.issues == []
    assert metrics.total_tokens == 13
    assert seen["options"]["num_gpu"] == 0


def test_ollama_rejects_negative_num_gpu(monkeypatch):
    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_NUM_GPU", "-1")
    with pytest.raises(AgentExecutionError, match="OLLAMA_NUM_GPU"):
        llm.generate_review("context", "instructions")


@pytest.mark.parametrize(
    "body",
    [
        {"done": False, "message": {"content": '{"issues":[]}'}},
        {"done": True, "done_reason": "length", "message": {"content": '{"issues":[]}'}},
        {"done": True, "message": {"content": "not json"}},
        {"done": True, "message": {"content": '{"issues":[{"sonar_key":"S1"}]}'}},
    ],
)
def test_ollama_rejects_incomplete_and_invalid_output(monkeypatch, body):
    class Client:
        def __init__(self, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *_):
            pass
        def post(self, *_args, **_kwargs):
            return SimpleNamespace(raise_for_status=lambda: None, json=lambda: body)

    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "ollama")
    monkeypatch.setattr(llm.httpx, "Client", Client)
    with pytest.raises(AgentExecutionError):
        llm.generate_review("source", "rules")


def test_ollama_errors_fail_closed(monkeypatch):
    class Client:
        def __init__(self, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *_):
            pass
        def post(self, *_args, **_kwargs):
            raise httpx.ConnectError("server unavailable")

    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "ollama")
    monkeypatch.setattr(llm.httpx, "Client", Client)
    with pytest.raises(AgentExecutionError, match="Local Ollama unavailable"):
        llm.generate_review("source", "rules")


def test_ollama_timeout_is_reported_as_inference_timeout(monkeypatch):
    class Client:
        def __init__(self, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *_):
            pass
        def post(self, *_args, **_kwargs):
            raise httpx.ReadTimeout("model did not finish")

    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "ollama")
    monkeypatch.setattr(llm.httpx, "Client", Client)
    with pytest.raises(AgentExecutionError, match="inference timed out"):
        llm.generate_review("source", "rules")

def test_provider_change_invalidates_both_review_caches(monkeypatch):
    issue = [{
        "sonar_key": "S1",
        "file": "source.py",
        "line": 1,
        "severity": "MAJOR",
        "code_context": "a = 1",
    }]
    candidate = PerformanceCandidate(
        file="source.py", target_type="function", target_name="sample",
        start_line=1, end_line=1, language="python", code="return 1",
    )
    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "openai")
    openai_signature = ai.batch_signature("sample", issue)
    openai_performance = performance.performance_batch_signature_for_candidates("sample", [candidate])
    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "ollama")
    ollama_signature = ai.batch_signature("sample", issue)
    ollama_performance = performance.performance_batch_signature_for_candidates("sample", [candidate])

    assert openai_signature != ollama_signature
    assert openai_performance != ollama_performance


def test_invalid_provider_is_rejected(monkeypatch):
    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "anything-else")
    with pytest.raises(AgentExecutionError, match="CODEGUARDIAN_LLM_PROVIDER"):
        llm.generate_review("x", "y")


def test_local_model_check_requires_no_openai_key(monkeypatch, capsys):
    class Client:
        def __init__(self, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *_):
            pass
        def get(self, url):
            return SimpleNamespace(
                raise_for_status=lambda: None,
                json=lambda: {"models": [{"name": "qwen3.6-fast:latest"}]},
            )

    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "ollama")
    monkeypatch.setattr(llm, "OLLAMA_MODEL", "qwen3.6-fast:latest")
    monkeypatch.setattr("codeguardian.diagnostics.httpx.Client", Client)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    assert print_model_diagnostics() is True
    captured = capsys.readouterr().out
    assert "Ollama model (qwen3.6-fast:latest)" in captured
    assert "OPENAI_API_KEY" not in captured
