import json
import os
import re

import httpx

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import CallToolResult

from codeguardian.logging_utils import logger
from codeguardian.models import AgentExecutionError
from codeguardian.production_policy import is_production, require_secure_endpoint
from codeguardian.text import get_code_context, resolve_scope


def clean_sonar_results(raw_results: CallToolResult) -> list[dict]:
    content_text = raw_results.content[0].text
    return parse_sonar_issue_payload(json.loads(content_text))


def parse_sonar_issue_payload(issues_data: dict | list) -> list[dict]:
    """Normalize a SonarQube JSON export or MCP response into review findings."""
    issues_list = issues_data.get("issues", []) if isinstance(issues_data, dict) else issues_data
    if not isinstance(issues_list, list):
        raise ValueError("Unexpected SonarQube issues format")

    cleaned = []
    for issue in issues_list:
        if not isinstance(issue, dict):
            continue
        # The SonarQube API uses textRange=null for file-level issues.
        text_range = issue.get("textRange") or {}
        if not isinstance(text_range, dict):
            text_range = {}
        cleaned.append({
            "sonar_key": issue.get("key", issue.get("sonar_key", "NO_KEY")),
            "severity": issue.get("severity"),
            "message": issue.get("message"),
            "line": text_range.get("startLine", issue.get("line", 0)),
            "file": (issue.get("component") or issue.get("file") or "").split(":")[-1],
        })

    return cleaned


async def fetch_sonar_issues(project_key: str) -> list[dict]:

    if is_production():
        return await fetch_sonar_issues_rest(project_key)

    sonar_token = os.getenv("SONARQUBE_AUTH_TOKEN", "").strip()
    if not sonar_token:
        raise AgentExecutionError("SONARQUBE_AUTH_TOKEN is required")
    sonar_url = os.getenv("SONARQUBE_HOST_URL", "http://sonarqube-server:9000")
    # Pass secrets by environment name, never as a Docker CLI argument.
    sonar_parameters = StdioServerParameters(
        command="docker",
        args=[
            "run",
            "-i",
            "--rm",
            "--init",
            "--pull=missing",
            "--network",
            "services-net",
            "-e",
            "SONARQUBE_URL",
            "-e",
            "SONARQUBE_TOKEN",
            "mcp/sonarqube",
        ],
        env={**os.environ, "SONARQUBE_URL": sonar_url, "SONARQUBE_TOKEN": sonar_token},
    )

    # Start the SonarQube client session using mcp tools
    results = None

    try:
        async with stdio_client(sonar_parameters) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                # Call the SonarQube tool to search for issues in the specified project
                arguments = {
                    "project_key": project_key,
                    "resolved": "false",
                }
                # A Community Build scan of a PR checkout does not necessarily
                # classify findings as SonarQube "new code". Keep this optional.
                if os.getenv("CODEGUARDIAN_SONAR_NEW_CODE_ONLY", "false").strip().lower() in {"1", "true", "yes", "on"}:
                    arguments["inNewCodePeriod"] = "true"
                results = await session.call_tool(
                    name="search_sonar_issues_in_projects",
                    arguments=arguments,
                )
                if results:
                    logger.info(f"SonarQube analysis completed successfully for project {project_key}.")

    except Exception as e:
        logger.error(f"Failed to connect to SonarQube: {e}")
        raise AgentExecutionError("SonarQube connection failed") from e

    # Clean the SonarQube results to save tokens and optimize the prompt by the most critical issues
    try:
        all_issues = clean_sonar_results(results)
    except Exception as e:
        logger.error(f"Failed to parse SonarQube results: {e}")
        raise AgentExecutionError("Failed to parse SonarQube results") from e

    return prepare_sonar_issues(all_issues)


async def fetch_sonar_issues_rest(project_key: str, client: httpx.AsyncClient | None = None) -> list[dict]:
    """Production SonarQube API reader without Docker or MCP subprocesses.

    Requires an allowlisted TLS endpoint, refuses redirects and bounds page
    count. Credentials are never passed as Docker arguments or logged.
    """
    if not isinstance(project_key, str) or not re.fullmatch(r"[\w.:-]{1,255}", project_key):
        raise AgentExecutionError("Invalid SonarQube project key")
    token = (os.getenv("SONARQUBE_AUTH_TOKEN") or "").strip()
    if not token:
        raise AgentExecutionError("SONARQUBE_AUTH_TOKEN is required")
    base_url = (os.getenv("SONARQUBE_HOST_URL") or "").strip().rstrip("/")
    hosts = {value.strip().lower()
             for value in os.getenv("CODEGUARDIAN_ALLOWED_SONAR_HOSTS", "").split(",")
             if value.strip()}
    if not hosts:
        raise AgentExecutionError("Production SonarQube requires CODEGUARDIAN_ALLOWED_SONAR_HOSTS")
    require_secure_endpoint(base_url, "SonarQube", permitted_hosts=hosts)

    async def collect(session: httpx.AsyncClient) -> list[dict]:
        findings: list[dict] = []
        for page in range(1, 22):
            try:
                response = await session.get(
                    base_url + "/api/issues/search",
                    params={"projects": project_key, "resolved": "false", "p": page, "ps": 500},
                    auth=httpx.BasicAuth(token, ""), timeout=30.0,
                )
                response.raise_for_status()
                payload = response.json()
            except (httpx.HTTPError, ValueError) as exc:
                raise AgentExecutionError("Production SonarQube API request failed") from exc
            if not isinstance(payload, dict) or not isinstance(payload.get("issues"), list):
                raise AgentExecutionError("Malformed SonarQube API response")
            total = (payload.get("paging") or {}).get("total", payload.get("total"))
            if type(total) is not int or total < 0 or total > 10_000:
                raise AgentExecutionError("SonarQube total missing or exceeds production safety limit")
            current = payload["issues"]
            if len(current) > 500 or len(findings) + len(current) > total:
                raise AgentExecutionError("SonarQube pagination returned inconsistent counts")
            if any(not isinstance(item, dict)
                   or not str(item.get("component", "")).startswith(project_key + ":")
                   for item in current):
                raise AgentExecutionError("SonarQube response contained issues from another project")
            findings.extend(current)
            if len(findings) == total:
                return prepare_sonar_issues(parse_sonar_issue_payload({"issues": findings}))
            if not current:
                raise AgentExecutionError("Incomplete SonarQube issue pagination")
        raise AgentExecutionError("SonarQube pagination exceeded its maximum page count")

    if client is not None:
        return await collect(client)
    async with httpx.AsyncClient(follow_redirects=False, trust_env=False) as session:
        return await collect(session)


def prepare_sonar_issues(all_issues: list[dict]) -> list[dict]:
    """Select existing repository files, prioritize issues and enrich source context."""
    severity_order = {
        "BLOCKER": 0,
        "CRITICAL": 1,
        "HIGH": 1,
        "MAJOR": 2,
        "MEDIUM": 2,
        "MINOR": 3,
        "LOW": 3,
        "INFO": 4,
    }

    root = os.path.realpath(os.getcwd())
    filtered_issues = []
    for issue in all_issues:
        path = issue.get("file", "")
        if not isinstance(path, str) or not path or os.path.isabs(path):
            continue
        target = os.path.realpath(os.path.join(root, path))
        if os.path.commonpath((root, target)) != root:
            continue
        if str(issue.get("severity", "")).upper() not in severity_order or not os.path.isfile(target):
            continue
        try:
            line = int(issue.get("line", 0) or 0)
        except (TypeError, ValueError):
            continue
        if line <= 0:
            continue
        filtered_issues.append({
            **issue,
            "severity": str(issue["severity"]).upper(),
            "line": line,
        })

    filtered_issues.sort(key=lambda issue: (
        severity_order.get(issue.get("severity"), 99),
        issue.get("file", ""),
        issue.get("line", 0),
    ))

    max_issues = int(os.getenv("CODEGUARDIAN_MAX_ISSUES", "35"))
    top_issues = filtered_issues[:max_issues]  # Limit the number of issues sent to the AI after sorting by severity

    for issue in top_issues:
        issue["code_context"] = get_code_context(issue["file"], issue["line"])

        scope = resolve_scope(issue["file"], issue["line"])
        issue["scope_kind"] = scope.kind
        issue["scope_name"] = scope.name
        issue["scope_start_line"] = scope.start_line
        issue["scope_end_line"] = scope.end_line

    return top_issues
