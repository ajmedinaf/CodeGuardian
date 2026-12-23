import json

import pytest
from conftest import open_findings

from codeguardian import ai
from codeguardian.errors import GuardianError

SQL = "def f(c, x):\n    c.execute(f'select {x}')\n"
GOOD = {
    "original": "    c.execute(f'select {x}')",
    "replacement": "    c.execute('select ?', (x,))",
    "imports": [],
    "explanation": "Parameterised.",
}


def answer_with(monkeypatch, provider, payload, seen=None):
    def fake(url, body=None, headers=None, timeout=180):
        if seen is not None:
            seen.update(url=url, body=body, headers=headers)
        text = json.dumps(payload)
        if provider == "ollama":
            return {"done_reason": "stop", "message": {"content": text}}
        if provider == "anthropic":
            return {"stop_reason": "end_turn", "content": [{"type": "text", "text": text}]}
        return {"choices": [{"finish_reason": "stop", "message": {"content": text}}]}

    monkeypatch.setattr(ai, "_request", fake)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    return ai.Assistant(provider, "some-model")


@pytest.mark.parametrize("provider", ["ollama", "anthropic", "openai"])
def test_providers_produce_a_reviewable_diff(make_project, monkeypatch, provider):
    project = make_project({"a.py": SQL}, answer_with(monkeypatch, provider, GOOD))
    proposal = project.propose(open_findings(project)[0]["id"])
    assert proposal["source"] == "ai"
    assert "+    c.execute('select ?', (x,))" in proposal["diff"]
    assert (project.root / "a.py").read_text() == SQL


@pytest.mark.parametrize("change, message", [
    ({"original": "not in the file"}, "exactly once"),
    ({"replacement": GOOD["original"]}, "safe change"),
    ({"replacement": "    c.execute("}, "valid Python"),
    ({"imports": ["import requests"]}, "standard-library"),
    ({"imports": ["import os; os.system('x')"]}, "standard-library"),
    ({"explanation": 3}, "expected shape"),
])
def test_bad_answers_are_refused(make_project, monkeypatch, change, message):
    project = make_project({"a.py": SQL}, answer_with(monkeypatch, "ollama", GOOD | change))
    with pytest.raises(GuardianError, match=message):
        project.propose(open_findings(project)[0]["id"])


def test_cloud_providers_never_receive_secrets(make_project, monkeypatch):
    seen: dict = {}
    assistant = answer_with(monkeypatch, "anthropic", GOOD, seen)
    value = "-".join(["example", "not", "real"])
    project = make_project({"a.py": f'API_KEY = "{value}"\n' + SQL}, assistant)
    project.propose(open_findings(project, "py/sql")[0]["id"])
    assert value not in json.dumps(seen["body"])
    assert seen["headers"]["anthropic-version"]


def test_unfinished_claude_answer_is_refused(make_project, monkeypatch):
    project = make_project({"a.py": SQL}, answer_with(monkeypatch, "anthropic", GOOD))
    monkeypatch.setattr(ai, "_request", lambda *a, **k: {"stop_reason": "refusal", "content": []})
    with pytest.raises(GuardianError, match="refusal"):
        project.propose(open_findings(project)[0]["id"])


def test_auto_never_selects_a_cloud_provider(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.delenv("CODEGUARDIAN_MODEL", raising=False)
    monkeypatch.setattr(ai, "_ollama_model", lambda: "")
    assert ai.connect("auto").provider == "none"
    assert ai.connect("anthropic").external


def test_cloud_provider_needs_its_key(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(GuardianError, match="OPENAI_API_KEY"):
        ai.connect("openai")
