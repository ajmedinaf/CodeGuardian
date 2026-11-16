"""Read-only local environment checks for CodeGuardian's CI integrations."""

import os
import shutil

import httpx

from codeguardian.llm import active_model, active_provider, ollama_base_url


REQUIRED_SETTINGS = (
    ("OpenAI API", "OPENAI_API_KEY"),
    ("SonarQube access", "SONARQUBE_AUTH_TOKEN"),
    ("Bitbucket username", "BITBUCKET_EMAIL"),
    ("Bitbucket API token", "BITBUCKET_API_TOKEN"),
    ("Atlassian MCP access", "ATLASSIAN_MCP_AUTH_HEADER"),
)


def print_diagnostics() -> bool:
    """Check full CI integration readiness, never displaying credential contents."""
    print("CodeGuardian environment diagnostics")
    model_ready = print_model_diagnostics()
    ready = model_ready
    for label, name in REQUIRED_SETTINGS:
        if name == "OPENAI_API_KEY":
            continue
        exists = bool(os.getenv(name, "").strip())
        print(f"  {'OK' if exists else 'MISSING':7}  {label} ({name})")
        ready = ready and exists
    docker_exists = shutil.which("docker") is not None
    print(f"  {'OK' if docker_exists else 'MISSING':7}  Docker CLI (SonarQube MCP)")
    ready = ready and docker_exists
    print("  Full execution also requires running services and a matching pull request.")
    return ready


def print_model_diagnostics() -> bool:
    """Check only the selected model provider, useful for standalone local reviews."""
    provider = active_provider()
    print(f"  Provider: {provider}")
    if provider == "openai":
        key_present = bool(os.getenv("OPENAI_API_KEY", "").strip())
        print(f"  {'OK' if key_present else 'MISSING':7}  OpenAI API (OPENAI_API_KEY)")
        print(f"  Model: {active_model()}")
        return key_present

    if provider == "ollama":
        # This local check only queries installed model metadata, no inference.
        try:
            with httpx.Client(timeout=3.0, trust_env=False) as client:
                response = client.get(f"{ollama_base_url()}/api/tags")
                response.raise_for_status()
                models = response.json()["models"]
                installed = {
                    str(model.get("name", "")) for model in models if isinstance(model, dict)
                }
            reachable = True
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            installed = set()
            reachable = False
        print(f"  {'OK' if reachable else 'MISSING':7}  Local Ollama server ({ollama_base_url()})")
        model_available = active_model() in installed or (
            ":" not in active_model() and f"{active_model()}:latest" in installed
        )
        print(f"  {'OK' if model_available else 'MISSING':7}  Ollama model ({active_model()})")
        print(f"  Model: {active_model()}")
        return reachable and model_available
    return False
