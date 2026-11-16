"""Read-only local environment checks for CodeGuardian's CI integrations."""

import os
import shutil


REQUIRED_SETTINGS = (
    ("OpenAI API", "OPENAI_API_KEY"),
    ("SonarQube access", "SONARQUBE_AUTH_TOKEN"),
    ("Bitbucket username", "BITBUCKET_EMAIL"),
    ("Bitbucket API token", "BITBUCKET_API_TOKEN"),
    ("Atlassian MCP access", "ATLASSIAN_MCP_AUTH_HEADER"),
)


def print_diagnostics() -> bool:
    """Print presence checks only, never the contents of a credential."""
    print("CodeGuardian environment diagnostics")
    ready = True
    for label, name in REQUIRED_SETTINGS:
        exists = bool(os.getenv(name, "").strip())
        print(f"  {'OK' if exists else 'MISSING':7}  {label} ({name})")
        ready = ready and exists
    docker_exists = shutil.which("docker") is not None
    print(f"  {'OK' if docker_exists else 'MISSING':7}  Docker CLI (SonarQube MCP)")
    ready = ready and docker_exists
    print(f"  Model: {os.getenv('OPENAI_MODEL', 'gpt-6.1-sol')}")
    print("  Full execution also requires running services and a matching pull request.")
    return ready
