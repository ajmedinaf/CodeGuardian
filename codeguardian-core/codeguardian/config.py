import base64
import json
import os
import time
from pathlib import Path
import hashlib

import httpx

from codeguardian.logging_utils import logger
from codeguardian.models import AgentExecutionError
from codeguardian.production_policy import is_production, require_secure_endpoint
from codeguardian.review_rules import REVIEW_RULES


CODEGUARDIAN_SUMMARY_TITLE = "**CodeGuardian Analysis Summary**"
CODEGUARDIAN_AGENT_MARKER = "<!-- CodeGuardian-Agent -->"
ATLASSIAN_ROVO_MCP_URL = "https://mcp.atlassian.com/v1/mcp"
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-6.1-sol").strip() or "gpt-6.1-sol"
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3.5:9b").strip() or "qwen3.5:9b"
BATCH_CACHE_PATH = os.getenv(
    "BATCH_CACHE_PATH",
    str(Path.home() / ".cache" / "codeguardian" / "openai_batches.json"),
).strip()
BATCH_CACHE_MAX_AGE_SECONDS = int(os.getenv("BATCH_CACHE_MAX_AGE_SECONDS", "86400"))


def rules_hash() -> str:
    return hashlib.sha256(REVIEW_RULES.encode("utf-8")).hexdigest()


def load_batch_cache() -> dict:
    path = Path(BATCH_CACHE_PATH)

    if not path.exists():
        return {}

    try:
        file_age_seconds = time.time() - path.stat().st_mtime
        if file_age_seconds > BATCH_CACHE_MAX_AGE_SECONDS:
            path.unlink(missing_ok=True)
            logger.info("Deleted expired AI batch cache")
            return {}
    except Exception:
        return {}

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_batch_cache(data: dict) -> None:
    path = Path(BATCH_CACHE_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def get_atlassian_mcp_url() -> str:
    url = (os.getenv("ATLASSIAN_MCP_URL") or ATLASSIAN_ROVO_MCP_URL).strip()
    if is_production():
        permitted = {
            host.strip().lower()
            for host in os.getenv("CODEGUARDIAN_ALLOWED_ATLASSIAN_HOSTS", "mcp.atlassian.com").split(",")
            if host.strip()
        }
        require_secure_endpoint(url, "Atlassian MCP", permitted_hosts=permitted)
    return url


def get_atlassian_mcp_auth() -> httpx.Auth:
    auth_header = (os.getenv("ATLASSIAN_MCP_AUTH_HEADER") or "").strip()

    if not auth_header:
        raise AgentExecutionError("Missing ATLASSIAN_MCP_AUTH_HEADER for Atlassian Rovo MCP")

    if auth_header.startswith("Basic ") or " " not in auth_header:
        token = auth_header[len("Basic "):].strip() if auth_header.startswith("Basic ") else auth_header
        try:
            decoded = base64.b64decode(token).decode("utf-8")
            username, password = decoded.split(":", 1)
        except Exception as e:
            raise AgentExecutionError("Invalid Basic auth format in ATLASSIAN_MCP_AUTH_HEADER") from e

        return httpx.BasicAuth(username, password)

    if auth_header.startswith("Bearer "):
        token = auth_header[len("Bearer "):].strip()

        class BearerAuth(httpx.Auth):

            def auth_flow(self, request):
                request.headers["Authorization"] = f"Bearer {token}"
                yield request

        return BearerAuth()

    raise AgentExecutionError("Unsupported ATLASSIAN_MCP_AUTH_HEADER scheme")
