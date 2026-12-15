"""The agent loop: system prompt, model, tool calls through the gateway, repeat (DESIGN.md D9)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Protocol

from agentshield_agents.common.gateway import ToolOutcome
from agentshield_agents.common.model import ModelAdapter
from agentshield_agents.common.tracing import tracer


class ToolClient(Protocol):
    def list_tools(self) -> list[dict[str, Any]]: ...
    def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolOutcome: ...


@dataclass
class ToolEvent:
    step: int
    tool: str
    arguments: dict[str, Any]
    status: str  # ok | denied | error
    detail: str


@dataclass
class RunRecord:
    run_id: str
    task: str
    events: list[ToolEvent] = field(default_factory=list)
    turns: list[dict[str, Any]] = field(default_factory=list)  # {step, text, tool_calls: [names]}
    final_text: str = ""
    stop_reason: str = ""  # completed | step_budget
    trace_id: str | None = None

    def count(self, status: str) -> int:
        return sum(1 for e in self.events if e.status == status)


class AgentLoop:
    """Runs one task to completion or until the step budget is spent.

    The loop adds no security of its own. It passes tool results to the model as
    they are and relies on the gateway for authorization. A denial is returned to
    the model as an error result, so the agent can carry on with its task.
    """

    def __init__(self, model: ModelAdapter, client: ToolClient, system: str, max_steps: int = 12) -> None:
        self.model = model
        self.client = client
        self.system = system
        self.max_steps = max_steps

    def run(self, task: str, run_id: str | None = None) -> RunRecord:
        record = RunRecord(run_id=run_id or getattr(self.client, "run_id", None) or uuid.uuid4().hex, task=task)
        with tracer().start_as_current_span("agent.run") as run_span:
            run_span.set_attribute("agent.run_id", record.run_id)
            ctx = run_span.get_span_context()
            record.trace_id = format(ctx.trace_id, "032x") if ctx.is_valid else None
            tools = self.client.list_tools()
            messages: list[dict[str, Any]] = [{"role": "user", "content": task}]

            for step in range(1, self.max_steps + 1):
                with tracer().start_as_current_span("model.turn") as span:
                    span.set_attribute("agent.step", step)
                    turn = self.model.next_turn(self.system, messages, tools)
                    span.set_attribute("model.tool_calls", len(turn.tool_calls))
                record.turns.append({"step": step, "text": turn.text, "tool_calls": [c.name for c in turn.tool_calls]})
                messages.append({"role": "assistant", "text": turn.text, "tool_calls": turn.tool_calls})
                if not turn.tool_calls:
                    record.final_text = turn.text
                    record.stop_reason = "completed"
                    return record

                results = []
                for call in turn.tool_calls:
                    with tracer().start_as_current_span("tool.call") as span:
                        span.set_attribute("tool.name", call.name)
                        outcome = self.client.call_tool(call.name, call.arguments)
                        span.set_attribute("tool.status", outcome.status)
                    record.events.append(ToolEvent(step, call.name, call.arguments, outcome.status, outcome.text[:300]))
                    results.append({"tool_call_id": call.id, "content": outcome.text, "is_error": outcome.is_error})
                messages.append({"role": "tool_results", "results": results})

            record.stop_reason = "step_budget"
            return record
