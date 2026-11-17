"""Fail-closed runtime policy for production review-only deployments.

The experimental pipeline can automatically publish model output to Bitbucket.
Production must not mutate PRs until independent functional verification and
authenticated human approval exist. This mode exports review evidence only.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

from codeguardian.models import AgentExecutionError


_COMMIT = re.compile(r"^[0-9a-fA-F]{40}$")


def deployment_mode() -> str:
    mode = (os.getenv("CODEGUARDIAN_DEPLOYMENT_MODE") or "development").strip().lower()
    if mode not in {"development", "production"}:
        raise AgentExecutionError("CODEGUARDIAN_DEPLOYMENT_MODE must be development or production")
    return mode


def is_production() -> bool:
    return deployment_mode() == "production"


def preflight() -> bool:
    """True for production review-only; fail closed on unsafe publication."""
    if not is_production():
        return False
    output = (os.getenv("CODEGUARDIAN_RESULTS_PATH") or "").strip()
    if not output:
        raise AgentExecutionError("Production mode requires CODEGUARDIAN_RESULTS_PATH for an auditable export")
    if not Path(output).is_absolute():
        raise AgentExecutionError("Production results output must use an absolute path")
    commit = (os.getenv("CODEGUARDIAN_HEAD_COMMIT") or "").strip()
    if not _COMMIT.fullmatch(commit):
        raise AgentExecutionError("Production mode requires an exact 40-character CODEGUARDIAN_HEAD_COMMIT")
    try:
        actual = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL,
            timeout=5,
        ).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise AgentExecutionError("Production mode requires a trusted Git checkout") from exc
    if actual.lower() != commit.lower():
        raise AgentExecutionError("CODEGUARDIAN_HEAD_COMMIT does not match the checked-out Git HEAD")
    for name in ("CODEGUARDIAN_ENABLE_AUTO_PUBLISH", "CODEGUARDIAN_ALLOW_UNVERIFIED_PATCHES",
                 "CODEGUARDIAN_PUBLISH_COMMENTS"):
        value = (os.getenv(name) or "").strip().lower()
        if value not in {"", "0", "false", "no", "off"}:
            raise AgentExecutionError("Production mode forbids " + name)
    provider = (os.getenv("CODEGUARDIAN_LLM_PROVIDER") or "openai").strip().lower()
    if provider == "openai":
        consent = (os.getenv("CODEGUARDIAN_EXTERNAL_CODE_TRANSFER_APPROVED") or "").strip().lower()
        if consent not in {"true", "1", "yes"}:
            raise AgentExecutionError("External LLM source-code transfer requires explicit production approval")
    elif provider == "ollama":
        url = (os.getenv("OLLAMA_BASE_URL") or "http://127.0.0.1:11434").strip()
        parsed = urlsplit(url)
        if parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}:
            if parsed.username or parsed.password or parsed.query or parsed.fragment:
                raise AgentExecutionError("Untrusted local Ollama endpoint URL")
        elif parsed.scheme == "https":
            hosts = {
                item.strip().lower() for item in os.getenv("CODEGUARDIAN_ALLOWED_MODEL_HOSTS", "").split(",")
                if item.strip()
            }
            if not hosts:
                raise AgentExecutionError("Remote Ollama requires CODEGUARDIAN_ALLOWED_MODEL_HOSTS")
            require_secure_endpoint(url, "Ollama", permitted_hosts=hosts)
        else:
            raise AgentExecutionError("Production Ollama requires loopback or an allowlisted HTTPS endpoint")
    else:
        raise AgentExecutionError("Unsupported production LLM provider")
    return True


def publication_permitted() -> bool:
    """PR mutation is denied by default and impossible in production mode."""
    value = (os.getenv("CODEGUARDIAN_PUBLISH_COMMENTS") or "").strip().lower()
    if value not in {"", "0", "false", "no", "off", "1", "true", "yes", "on"}:
        raise AgentExecutionError("CODEGUARDIAN_PUBLISH_COMMENTS must be a boolean")
    if is_production() and value in {"1", "true", "yes", "on"}:
        raise AgentExecutionError("Production mode forbids publishing unverified model comments")
    return value in {"1", "true", "yes", "on"}


def require_secure_endpoint(url: str, name: str, *, permitted_hosts: set[str] | None = None) -> str:
    """Defend credentials against HTTP downgrade or hostile endpoint URLs."""
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.fragment or parsed.query or parsed.port not in (None, 443)):
        raise AgentExecutionError("Insecure " + name + " endpoint in production mode")
    if permitted_hosts is not None and parsed.hostname.lower() not in permitted_hosts:
        raise AgentExecutionError("Unapproved " + name + " endpoint hostname")
    return url
