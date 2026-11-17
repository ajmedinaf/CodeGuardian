"""Production deployment gates are fail closed."""

import asyncio
import sys
from pathlib import Path

import pytest

from codeguardian import runtime
from codeguardian.bitbucket import get_bitbucket_api_base_url
from codeguardian.config import get_atlassian_mcp_url
from codeguardian.models import AgentExecutionError
from codeguardian import production_policy
from codeguardian.production_policy import deployment_mode, preflight, publication_permitted


def prod(monkeypatch):
    monkeypatch.setenv("CODEGUARDIAN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("CODEGUARDIAN_RESULTS_PATH", str(Path.cwd() / "codeguardian-results.json"))
    monkeypatch.setenv("CODEGUARDIAN_HEAD_COMMIT", "a" * 40)
    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434")
    monkeypatch.setattr(production_policy.subprocess, "check_output", lambda *args, **kwargs: "a" * 40)
    monkeypatch.delenv("CODEGUARDIAN_ENABLE_AUTO_PUBLISH", raising=False)
    monkeypatch.delenv("CODEGUARDIAN_ALLOW_UNVERIFIED_PATCHES", raising=False)
    monkeypatch.delenv("CODEGUARDIAN_PUBLISH_COMMENTS", raising=False)


def test_configuration_preflight_fails_closed(monkeypatch):
    monkeypatch.delenv("CODEGUARDIAN_DEPLOYMENT_MODE", raising=False)
    assert deployment_mode() == "development" and preflight() is False
    prod(monkeypatch)
    assert preflight() is True
    monkeypatch.delenv("CODEGUARDIAN_RESULTS_PATH")
    with pytest.raises(AgentExecutionError, match="RESULTS_PATH"):
        preflight()
    monkeypatch.setenv("CODEGUARDIAN_RESULTS_PATH", str(Path.cwd() / "report.json"))
    monkeypatch.setenv("CODEGUARDIAN_HEAD_COMMIT", "feature")
    with pytest.raises(AgentExecutionError, match="HEAD_COMMIT"):
        preflight()


@pytest.mark.parametrize("flag", ["CODEGUARDIAN_ENABLE_AUTO_PUBLISH", "CODEGUARDIAN_ALLOW_UNVERIFIED_PATCHES"])
def test_refuses_bypass_flags(monkeypatch, flag):
    prod(monkeypatch)
    monkeypatch.setenv(flag, "true")
    with pytest.raises(AgentExecutionError, match="forbids"):
        preflight()


@pytest.mark.parametrize("uri", [
    "http://api.bitbucket.org/2.0",
    "https://api.bitbucket.org:8443/2.0",
    "https://user:secret@api.bitbucket.org/2.0",
    "https://evil.example/2.0",
    "https://api.bitbucket.org/2.0?password=xyz",
])
def test_unsafe_bitbucket_endpoints_refused(monkeypatch, uri):
    prod(monkeypatch)
    monkeypatch.setenv("BITBUCKET_URL", uri)
    with pytest.raises(AgentExecutionError):
        get_bitbucket_api_base_url()


def test_explicit_corporate_endpoint_and_atlassian_tls(monkeypatch):
    prod(monkeypatch)
    monkeypatch.setenv("CODEGUARDIAN_ALLOWED_BITBUCKET_HOSTS", "bitbucket.corp.example")
    monkeypatch.setenv("BITBUCKET_URL", "https://bitbucket.corp.example/api/2.0")
    assert get_bitbucket_api_base_url() == "https://bitbucket.corp.example/api/2.0"
    monkeypatch.setenv("ATLASSIAN_MCP_URL", "http://mcp.atlassian.com/v1/mcp")
    with pytest.raises(AgentExecutionError, match="Insecure"):
        get_atlassian_mcp_url()


def test_publication_opt_in_only_for_development(monkeypatch):
    monkeypatch.setenv("CODEGUARDIAN_DEPLOYMENT_MODE", "development")
    monkeypatch.delenv("CODEGUARDIAN_PUBLISH_COMMENTS", raising=False)
    assert publication_permitted() is False
    monkeypatch.setenv("CODEGUARDIAN_PUBLISH_COMMENTS", "true")
    assert publication_permitted() is True
    prod(monkeypatch)
    assert publication_permitted() is False
    monkeypatch.setenv("CODEGUARDIAN_PUBLISH_COMMENTS", "true")
    with pytest.raises(AgentExecutionError, match="forbids"):
        preflight()


def test_production_refuses_external_code_transfer_without_approval(monkeypatch):
    prod(monkeypatch)
    monkeypatch.setenv("CODEGUARDIAN_LLM_PROVIDER", "openai")
    monkeypatch.delenv("CODEGUARDIAN_EXTERNAL_CODE_TRANSFER_APPROVED", raising=False)
    with pytest.raises(AgentExecutionError, match="source-code transfer"):
        preflight()
    monkeypatch.setenv("CODEGUARDIAN_EXTERNAL_CODE_TRANSFER_APPROVED", "true")
    assert preflight() is True


def test_production_refuses_unauthenticated_remote_ollama(monkeypatch):
    prod(monkeypatch)
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434")
    with pytest.raises(AgentExecutionError, match="loopback"):
        preflight()
    monkeypatch.setenv("OLLAMA_BASE_URL", "https://models.corp.example")
    with pytest.raises(AgentExecutionError, match="ALLOWED_MODEL_HOSTS"):
        preflight()
    monkeypatch.setenv("CODEGUARDIAN_ALLOWED_MODEL_HOSTS", "models.corp.example")
    assert preflight() is True


def test_production_file_mode_never_mutates_pr(monkeypatch, tmp_path):
    prod(monkeypatch)
    monkeypatch.setattr(sys, "argv", ["agent.py", "--file", str(tmp_path / "event.json")])
    monkeypatch.setattr(runtime, "load_webhook_data", lambda _: ("example", "23", "repo", "workspace"))

    async def empty_sonar(_):
        return []

    async def forbidden_publish(*args, **kwargs):
        pytest.fail("Production must never publish to a PR")

    exports = []
    metrics = []
    monkeypatch.setattr(runtime, "fetch_sonar_issues", empty_sonar)
    monkeypatch.setattr(runtime, "report_to_bitbucket", forbidden_publish)
    monkeypatch.setattr(runtime, "performance_enabled", lambda: False)
    monkeypatch.setattr(runtime, "validate_maven_compile", lambda: pytest.fail("Maven cannot run in production reviewer"))
    monkeypatch.setattr(runtime, "export_results_if_enabled", lambda **kw: exports.append(kw))
    monkeypatch.setattr(runtime, "push_execution_metrics", lambda *args: metrics.append(args))
    asyncio.run(runtime.main())
    assert len(exports) == 1 and metrics == []
    assert exports[0]["required"] is True


def test_untrusted_sonar_json_preview_is_refused_in_production(monkeypatch):
    prod(monkeypatch)
    with pytest.raises(AgentExecutionError, match="prohibits untrusted"):
        runtime.run_local_preview("arbitrary.json")
