"""Production SonarQube reader uses authenticated HTTPS, not Docker or MCP."""

import asyncio

import httpx
import pytest

from codeguardian import sonarqube
from codeguardian.models import AgentExecutionError


def production_env(monkeypatch):
    monkeypatch.setenv("CODEGUARDIAN_DEPLOYMENT_MODE", "production")
    monkeypatch.setenv("SONARQUBE_HOST_URL", "https://sonar.example")
    monkeypatch.setenv("CODEGUARDIAN_ALLOWED_SONAR_HOSTS", "sonar.example")
    monkeypatch.setenv("SONARQUBE_AUTH_TOKEN", "fixture-token")
    monkeypatch.setattr(sonarqube, "prepare_sonar_issues", lambda issues: issues)


def mock_client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def sample_issue(index):
    return {"key": "KEY-" + str(index), "component": "test-project:src/main/java/Example.java",
            "message": "Test only", "severity": "MAJOR", "line": 1}


def test_authenticated_rest_paginates_multiple_pages_without_docker(monkeypatch):
    production_env(monkeypatch)
    requests = []

    def respond(request):
        requests.append(request)
        assert request.url.scheme == "https"
        assert request.url.path == "/api/issues/search"
        assert request.url.params["projects"] == "test-project"
        assert request.headers["authorization"].startswith("Basic ")
        page = int(request.url.params["p"])
        first = list(range(500)) if page == 1 else [500]
        return httpx.Response(200, json={"paging": {"total": 501},
                                         "issues": [sample_issue(i) for i in first]})

    async def run():
        async with mock_client(respond) as session:
            return await sonarqube.fetch_sonar_issues_rest("test-project", session)

    issues = asyncio.run(run())
    assert len(issues) == 501
    assert len(requests) == 2
    assert issues[-1]["sonar_key"] == "KEY-500"


@pytest.mark.parametrize("address", ["http://sonar.example", "https://evil.example", "https://sonar.example:8080"])
def test_no_downgrade_or_unapproved_host(monkeypatch, address):
    production_env(monkeypatch)
    monkeypatch.setenv("SONARQUBE_HOST_URL", address)
    with pytest.raises(AgentExecutionError):
        asyncio.run(sonarqube.fetch_sonar_issues_rest("test-project"))


def test_unexpected_project_issue_is_rejected(monkeypatch):
    production_env(monkeypatch)

    def respond(_):
        issue = sample_issue(0)
        issue["component"] = "other-project:src/main/java/Example.java"
        return httpx.Response(200, json={"paging": {"total": 1}, "issues": [issue]})

    async def run():
        async with mock_client(respond) as session:
            return await sonarqube.fetch_sonar_issues_rest("test-project", session)

    with pytest.raises(AgentExecutionError, match="another project"):
        asyncio.run(run())


def test_oversized_query_is_refused_without_reading_code(monkeypatch):
    production_env(monkeypatch)

    def respond(_):
        return httpx.Response(200, json={"paging": {"total": 10001}, "issues": []})

    async def run():
        async with mock_client(respond) as session:
            return await sonarqube.fetch_sonar_issues_rest("test-project", session)

    with pytest.raises(AgentExecutionError, match="safety limit"):
        asyncio.run(run())


def test_production_dispatch_does_not_start_an_mcp_or_docker_process(monkeypatch):
    production_env(monkeypatch)

    async def fake_rest(key):
        assert key == "test-project"
        return [{"sonar_key": "SYNTHETIC-REST-ONLY"}]

    monkeypatch.setattr(sonarqube, "fetch_sonar_issues_rest", fake_rest)
    assert asyncio.run(sonarqube.fetch_sonar_issues("test-project")) == [
        {"sonar_key": "SYNTHETIC-REST-ONLY"}
    ]


def test_http_redirect_is_refused(monkeypatch):
    production_env(monkeypatch)

    def redirect(_):
        return httpx.Response(302, headers={"location": "https://evil.example/api/issues/search"})

    async def run():
        async with mock_client(redirect) as session:
            return await sonarqube.fetch_sonar_issues_rest("test-project", session)

    with pytest.raises(AgentExecutionError, match="API request failed"):
        asyncio.run(run())
