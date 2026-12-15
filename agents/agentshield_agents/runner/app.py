"""Agent runner: receives trigger events from the gateway's outbox dispatcher and runs agents.

``POST /events`` answers 202 immediately and runs the agent in the background, so the
dispatcher never holds a database row lock for the length of an LLM run. Delivery is at
least once, so events are deduplicated on ``event_id``.

Each event type is handled by one :class:`Handler`: ``ticket.created`` starts the Support Agent,
``security_event`` starts the Security Analyst.
"""

from __future__ import annotations

import dataclasses
import os
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from opentelemetry import context as otel_context
from opentelemetry import propagate
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from agentshield_agents.common.gateway import GatewayMCPClient
from agentshield_agents.common.loop import RunRecord
from agentshield_agents.common.scripted import InjectedAnalyst, NaiveModel, ScriptedAnalyst
from agentshield_agents.common.tracing import setup_tracing
from agentshield_agents.runner.store import RunStore
from agentshield_agents.security_analyst.agent import AGENT_ID as ANALYST_ID
from agentshield_agents.security_analyst.agent import run_security_analyst
from agentshield_agents.support.agent import AGENT_ID as SUPPORT_ID
from agentshield_agents.support.agent import run_support_agent


@dataclass
class Handler:
    agent_id: str
    model_name: str
    subject_of: Callable[[dict[str, Any]], str | None]  # None means the payload is malformed
    run: Callable[[dict[str, Any], str], RunRecord]  # (event, run_id) -> record


def _client_factory(agent_id: str) -> Callable[[str], GatewayMCPClient]:
    key_dir = Path(os.environ.get("AGENT_KEY_DIR", "/run/secrets"))
    return lambda run_id: GatewayMCPClient(
        gateway_url=os.environ.get("GATEWAY_URL", "http://localhost:8090"),
        agent_id=agent_id,
        private_key_path=key_dir / f"{agent_id}.key",
        issuer=os.environ.get("OIDC_ISSUER", "http://localhost:8180/realms/agentshield"),
        token_url=os.environ.get("OIDC_TOKEN_URL"),
        assertion_audience=os.environ.get("OIDC_ASSERTION_AUDIENCE"),
        run_id=run_id,
    )


def support_handler(model_kind: str) -> Handler:
    clients = _client_factory(SUPPORT_ID)

    def model_for(ticket_id: str):
        if model_kind == "claude":
            from agentshield_agents.common.model import ClaudeAdapter

            return ClaudeAdapter()
        return NaiveModel(ticket_id)

    return Handler(
        SUPPORT_ID, model_kind,
        lambda ev: (ev.get("payload") or {}).get("ticket_id"),
        lambda ev, run_id: run_support_agent(ev["payload"]["ticket_id"], model_for(ev["payload"]["ticket_id"]), clients(run_id)),
    )


def analyst_handler(model_kind: str) -> Handler:
    clients = _client_factory(ANALYST_ID)

    def model_for(payload: dict[str, Any]):
        if model_kind == "claude":
            from agentshield_agents.common.model import ClaudeAdapter

            return ClaudeAdapter()
        if model_kind == "naive-injected":
            return InjectedAnalyst(payload)
        return ScriptedAnalyst(payload)

    def subject(ev: dict[str, Any]) -> str | None:
        p = ev.get("payload") or {}
        return f"{p['rule']}:{p['agent_id']}" if p.get("rule") and p.get("agent_id") and p.get("run_id") else None

    def run(ev: dict[str, Any], run_id: str) -> RunRecord:
        payload = {**ev["payload"], "event_id": ev["event_id"]}
        return run_security_analyst(payload, model_for(payload), clients(run_id))

    return Handler(ANALYST_ID, model_kind, subject, run)


def create_app(store: RunStore, handlers: dict[str, Handler], run_in_thread: bool = True) -> Starlette:
    def execute(handler: Handler, event: dict[str, Any], run_id: str, ctx: otel_context.Context) -> None:
        token = otel_context.attach(ctx)  # continue the trace that triggered this run
        try:
            record = handler.run(event, run_id)
            store.finish(run_id, record.stop_reason, trace_id=record.trace_id, final_text=record.final_text,
                         turns=record.turns, events=[dataclasses.asdict(e) for e in record.events])
        except Exception as e:  # a failed run must be visible, never silent
            store.finish(run_id, "failed", trace_id=None, error=f"{type(e).__name__}: {e}")
        finally:
            otel_context.detach(token)

    async def events(request: Request) -> JSONResponse:
        body = await request.json()
        event_id, event_type = body.get("event_id"), body.get("event_type")
        handler = handlers.get(event_type)
        subject = handler.subject_of(body) if handler and event_id else None
        if not subject:
            return JSONResponse({"error": f"unsupported or malformed event ({event_type})"}, status_code=400)
        run_id = uuid.uuid4().hex
        if not store.start(run_id, event_id, handler.agent_id, event_type, subject, handler.model_name):
            existing = store.find(event_id=event_id)[0]
            return JSONResponse({"run_id": existing["run_id"], "duplicate": True}, status_code=200)
        ctx = propagate.extract(dict(request.headers))
        if run_in_thread:
            threading.Thread(target=execute, args=(handler, body, run_id, ctx), daemon=True).start()
        else:
            execute(handler, body, run_id, ctx)
        return JSONResponse({"run_id": run_id}, status_code=202)

    async def runs(request: Request) -> JSONResponse:
        q = request.query_params
        return JSONResponse({"runs": store.find(trace_id=q.get("trace_id"), event_id=q.get("event_id"))})

    async def run(request: Request) -> JSONResponse:
        found = store.find(run_id=request.path_params["run_id"])
        return JSONResponse(found[0]) if found else JSONResponse({"error": "not found"}, status_code=404)

    async def health(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    return Starlette(routes=[
        Route("/events", events, methods=["POST"]),
        Route("/runs", runs, methods=["GET"]),
        Route("/runs/{run_id}", run, methods=["GET"]),
        Route("/healthz", health, methods=["GET"]),
    ])


def app_from_env() -> Starlette:
    setup_tracing("agent-runner")
    default = "claude" if os.environ.get("ANTHROPIC_API_KEY") else "naive"
    support_model = os.environ.get("AGENT_MODEL") or default
    # Offline analyst options: "scripted" (competent), "naive-injected" (obeys the evidence), or "claude".
    analyst_model = os.environ.get("ANALYST_MODEL") or ("claude" if default == "claude" else "scripted")
    return create_app(RunStore(os.environ.get("RUNS_DB", "/data/runs.db")), {
        "ticket.created": support_handler(support_model),
        "security_event": analyst_handler(analyst_model),
    })
