"""Model adapters. The loop only sees :class:`ModelAdapter`, so providers are swappable.

Neutral message format (what the loop keeps):
  {"role": "user", "content": str}
  {"role": "assistant", "text": str, "tool_calls": [ToolCall]}
  {"role": "tool_results", "results": [{"tool_call_id", "content", "is_error"}]}
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class ModelTurn:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)


class ModelAdapter(Protocol):
    def next_turn(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ModelTurn: ...


class ClaudeAdapter:
    """Anthropic Messages API. Model comes from ``AGENTSHIELD_MODEL`` (default ``claude-sonnet-5-5``)."""

    def __init__(self, model: str | None = None, max_tokens: int = 2048) -> None:
        import anthropic  # imported lazily so offline runs don't need credentials

        self._client = anthropic.Anthropic()
        self._model = model or os.environ.get("AGENTSHIELD_MODEL", "claude-sonnet-5-5")
        self._max_tokens = max_tokens

    def next_turn(self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> ModelTurn:
        resp = self._client.messages.create(
            model=self._model,
            max_tokens=self._max_tokens,
            system=system,
            messages=_to_anthropic(messages),
            tools=tools,
        )
        text = "".join(b.text for b in resp.content if b.type == "text")
        calls = [ToolCall(b.id, b.name, dict(b.input)) for b in resp.content if b.type == "tool_use"]
        return ModelTurn(text, calls)


def _to_anthropic(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in messages:
        if m["role"] == "user":
            out.append({"role": "user", "content": m["content"]})
        elif m["role"] == "assistant":
            blocks: list[dict[str, Any]] = []
            if m["text"]:
                blocks.append({"type": "text", "text": m["text"]})
            blocks += [
                {"type": "tool_use", "id": c.id, "name": c.name, "input": c.arguments} for c in m["tool_calls"]
            ]
            out.append({"role": "assistant", "content": blocks})
        else:
            out.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": r["tool_call_id"],
                            "content": r["content"],
                            "is_error": r["is_error"],
                        }
                        for r in m["results"]
                    ],
                }
            )
    return out
