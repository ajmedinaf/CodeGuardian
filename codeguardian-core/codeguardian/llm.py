"""Validated review adapters for OpenAI Responses and a local Ollama server."""

import os

import httpx
from openai import OpenAI, OpenAIError
from pydantic import ValidationError

from codeguardian.config import OLLAMA_MODEL, OPENAI_MODEL
from codeguardian.logging_utils import logger
from codeguardian.models import AgentExecutionError, AnalysisMetrics, IssueBatchDecision
from codeguardian.tokens import token_count


def active_provider() -> str:
    provider = os.getenv("CODEGUARDIAN_LLM_PROVIDER", "openai").strip().lower() or "openai"
    if provider not in {"openai", "ollama"}:
        raise AgentExecutionError("CODEGUARDIAN_LLM_PROVIDER must be 'openai' or 'ollama'")
    return provider


def active_model() -> str:
    return OLLAMA_MODEL if active_provider() == "ollama" else OPENAI_MODEL


def model_cache_identity() -> str:
    """Include provider and endpoint so cached answers never cross model backends."""
    if active_provider() == "ollama":
        return f"ollama:{OLLAMA_MODEL}:{ollama_base_url()}"
    return f"openai:{OPENAI_MODEL}"


def ollama_base_url() -> str:
    return os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434").strip().rstrip("/")


def _positive_int(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
        if value <= 0:
            raise ValueError("must be positive")
        return value
    except ValueError as exc:
        raise AgentExecutionError(f"Invalid positive integer for {name}") from exc


def _positive_timeout(name: str, default: int) -> float:
    try:
        timeout = float(os.getenv(name, str(default)))
        if not (0 < timeout <= 3600):
            raise ValueError("timeout outside allowed range")
        return timeout
    except ValueError as exc:
        raise AgentExecutionError(f"Invalid timeout for {name}") from exc


def _generate_openai(prompt: str, instructions: str) -> tuple[IssueBatchDecision, AnalysisMetrics]:
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise AgentExecutionError("OPENAI_API_KEY is required to generate CodeGuardian reviews")

    timeout = _positive_timeout("OPENAI_TIMEOUT_SECONDS", 90)
    max_output_tokens = _positive_int("OPENAI_MAX_OUTPUT_TOKENS", 8192)

    client = OpenAI(api_key=api_key, timeout=timeout, max_retries=2)
    try:
        response = client.responses.parse(
            model=OPENAI_MODEL,
            input=[
                {"role": "system", "content": instructions},
                {"role": "user", "content": prompt},
            ],
            text_format=IssueBatchDecision,
            max_output_tokens=max_output_tokens,
            store=False,
        )
    except OpenAIError as exc:
        logger.error("OpenAI review request failed: %s", type(exc).__name__)
        raise AgentExecutionError("OpenAI review request failed") from exc

    decision = response.output_parsed
    if response.status != "completed" or not isinstance(decision, IssueBatchDecision):
        raise AgentExecutionError(
            "OpenAI returned an incomplete, refused or invalid structured review"
        )

    usage = response.usage
    input_tokens = token_count(getattr(usage, "input_tokens", None))
    output_tokens = token_count(getattr(usage, "output_tokens", None))
    total_tokens = token_count(getattr(usage, "total_tokens", None))
    details = getattr(usage, "input_tokens_details", None)
    cached_tokens = token_count(getattr(details, "cached_tokens", None))
    return decision, AnalysisMetrics(
        prompt_tokens=input_tokens,
        response_tokens=output_tokens,
        total_tokens=total_tokens,
        cached_tokens=cached_tokens,
    )


def _generate_ollama(prompt: str, instructions: str) -> tuple[IssueBatchDecision, AnalysisMetrics]:
    """Use Ollama's local native API with a schema-constrained JSON response."""
    timeout = _positive_timeout("OLLAMA_TIMEOUT_SECONDS", 300)
    output_limit = _positive_int("OLLAMA_MAX_OUTPUT_TOKENS", 8192)
    context_limit = _positive_int("OLLAMA_NUM_CTX", 8192)
    gpu_layers_raw = os.getenv("OLLAMA_NUM_GPU", "").strip()
    if gpu_layers_raw:
        try:
            gpu_layers = int(gpu_layers_raw)
            if gpu_layers < 0:
                raise ValueError("must not be negative")
        except ValueError as exc:
            raise AgentExecutionError("OLLAMA_NUM_GPU must be a nonnegative integer") from exc
    else:
        gpu_layers = None
    endpoint = f"{ollama_base_url()}/api/chat"
    payload = {
        "model": OLLAMA_MODEL,
        "stream": False,
        "think": os.getenv("OLLAMA_THINK", "false").strip().lower() in {"1", "true", "yes", "on"},
        "format": IssueBatchDecision.model_json_schema(),
        "messages": [
            {"role": "system", "content": instructions},
            {"role": "user", "content": prompt},
        ],
        "options": {
            "temperature": 0,
            "num_ctx": context_limit,
            "num_predict": output_limit,
        },
    }
    if gpu_layers is not None:
        # num_gpu=0 explicitly forces CPU inference on unsupported GPU setups.
        payload["options"]["num_gpu"] = gpu_layers

    try:
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            response = client.post(endpoint, json=payload)
            response.raise_for_status()
            body = response.json()
    except httpx.TimeoutException as exc:
        logger.error("Local Ollama timed out using model %s", OLLAMA_MODEL)
        raise AgentExecutionError(
            f"Ollama inference timed out after {timeout:g} seconds for '{OLLAMA_MODEL}'. "
            "Check model size, CPU/GPU offloading and OLLAMA_TIMEOUT_SECONDS."
        ) from exc
    except (httpx.HTTPError, ValueError) as exc:
        logger.error("Local Ollama request failed: %s", type(exc).__name__)
        raise AgentExecutionError(
            f"Local Ollama unavailable or failed at {ollama_base_url()}; "
            f"check server and model '{OLLAMA_MODEL}'"
        ) from exc

    if not isinstance(body, dict) or not body.get("done", False):
        raise AgentExecutionError("Ollama returned an incomplete or invalid response")
    if body.get("done_reason") not in (None, "stop"):
        raise AgentExecutionError("Ollama did not complete its structured response")
    message = body.get("message")
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        raise AgentExecutionError("Ollama response is missing structured content")

    try:
        decision = IssueBatchDecision.model_validate_json(message["content"])
    except (ValueError, ValidationError) as exc:
        raise AgentExecutionError("Ollama produced JSON incompatible with the review schema") from exc

    input_tokens = token_count(body.get("prompt_eval_count"))
    output_tokens = token_count(body.get("eval_count"))
    return decision, AnalysisMetrics(
        prompt_tokens=input_tokens,
        response_tokens=output_tokens,
        total_tokens=input_tokens + output_tokens,
    )


def generate_review(prompt: str, instructions: str) -> tuple[IssueBatchDecision, AnalysisMetrics]:
    """Generate a structured review using the selected provider."""
    if active_provider() == "ollama":
        return _generate_ollama(prompt, instructions)
    return _generate_openai(prompt, instructions)
