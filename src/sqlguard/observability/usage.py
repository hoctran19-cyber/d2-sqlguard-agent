"""Token usage reported by LLM providers, shared by the production planners and the lab agent.

Only counts the provider itself reports are kept. A provider that reports nothing gives
``None`` (unknown), never a zero, so cost reports can tell "free" from "not measured".
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class TokenUsage:
    """Token counts for one or more LLM calls.

    ``thought_tokens`` are reasoning tokens (Gemini ``thoughtsTokenCount``); providers bill them
    at the output rate, so cost uses ``output_tokens + thought_tokens``.
    """

    input_tokens: int = 0
    output_tokens: int = 0
    thought_tokens: int = 0
    total_tokens: int = 0

    def __add__(self, other: TokenUsage) -> TokenUsage:
        return TokenUsage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            thought_tokens=self.thought_tokens + other.thought_tokens,
            total_tokens=self.total_tokens + other.total_tokens,
        )

    def to_payload(self) -> dict[str, int]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "thought_tokens": self.thought_tokens,
            "total_tokens": self.total_tokens,
        }


def add_usage(total: TokenUsage | None, extra: TokenUsage | None) -> TokenUsage | None:
    """Sum that keeps ``None`` only while nothing has been reported."""
    if extra is None:
        return total
    return extra if total is None else total + extra


def _non_neg_int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def gemini_usage(metadata: Any) -> TokenUsage | None:
    """Parse Gemini ``usageMetadata``; ``None`` when no token count is present."""
    if not isinstance(metadata, dict):
        return None
    token_keys = (
        "promptTokenCount",
        "candidatesTokenCount",
        "thoughtsTokenCount",
        "totalTokenCount",
    )
    if not any(key in metadata for key in token_keys):
        return None
    input_tokens = _non_neg_int(metadata.get("promptTokenCount"))
    output_tokens = _non_neg_int(metadata.get("candidatesTokenCount"))
    thought_tokens = _non_neg_int(metadata.get("thoughtsTokenCount"))
    total_tokens = _non_neg_int(metadata.get("totalTokenCount")) or (
        input_tokens + output_tokens + thought_tokens
    )
    return TokenUsage(
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        thought_tokens=thought_tokens,
        total_tokens=total_tokens,
    )


def ollama_usage(data: Any) -> TokenUsage | None:
    """Parse Ollama ``/api/chat`` counters (``prompt_eval_count``, ``eval_count``).

    Ollama omits ``prompt_eval_count`` when the prompt was served from its cache, so a missing
    field counts as 0 as long as at least one counter is present.
    """
    if not isinstance(data, dict):
        return None
    if "prompt_eval_count" not in data and "eval_count" not in data:
        return None
    input_tokens = _non_neg_int(data.get("prompt_eval_count"))
    output_tokens = _non_neg_int(data.get("eval_count"))
    return TokenUsage(
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        total_tokens=input_tokens + output_tokens,
    )
