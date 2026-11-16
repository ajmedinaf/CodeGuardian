"""OpenAI Responses adapter shared by defect and optimization reviews."""

import os

from openai import OpenAI, OpenAIError

from codeguardian.config import OPENAI_MODEL
from codeguardian.logging_utils import logger
from codeguardian.models import AgentExecutionError, AnalysisMetrics, IssueBatchDecision
from codeguardian.tokens import token_count


def generate_review(prompt: str, instructions: str) -> tuple[IssueBatchDecision, AnalysisMetrics]:
    """Return a schema-checked response; fail closed on incomplete API responses."""
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise AgentExecutionError("OPENAI_API_KEY is required to generate CodeGuardian reviews")

    try:
        timeout = float(os.getenv("OPENAI_TIMEOUT_SECONDS", "90"))
        max_output_tokens = int(os.getenv("OPENAI_MAX_OUTPUT_TOKENS", "8192"))
        if timeout <= 0 or max_output_tokens <= 0:
            raise ValueError("Values must be positive")
    except ValueError as exc:
        raise AgentExecutionError("Invalid OpenAI timeout or output-token configuration") from exc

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
