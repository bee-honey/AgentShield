"""Agent runner: receives trigger events from the gateway's outbox dispatcher and runs agents.

``POST /events`` answers 202 immediately and runs the agent in the background, so the
dispatcher never holds a database row lock for the length of an LLM run. Delivery is at
least once, so events are deduplicated on ``event_id``.
"""

from __future__ import annotations

import dataclasses
import os
import threading
import uuid
from pathlib import Path
from typing import Callable

from opentelemetry import context as otel_context
from opentelemetry import propagate
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from agentshield_agents.common.gateway import GatewayMCPClient
from agentshield_agents.common.loop import ToolClient
from agentshield_agents.common.model import ModelAdapter
from agentshield_agents.common.scripted import NaiveModel
from agentshield_agents.common.tracing import setup_tracing
from agentshield_agents.runner.store import RunStore
from agentshield_agents.support.agent import AGENT_ID, run_support_agent

ModelFactory = Callable[[str], ModelAdapter]
ClientFactory = Callable[[str], ToolClient]


def default_model_factory(kind: str) -> ModelFactory:
    if kind == "claude":
        from agentshield_agents.common.model import ClaudeAdapter

        return lambda ticket_id: ClaudeAdapter()
    return lambda ticket_id: NaiveModel(ticket_id)


def default_client_factory() -> ClientFactory:
    key = os.environ.get("AGENT_KEY", str(Path("/run/secrets") / f"{AGENT_ID}.key"))
    issuer = os.environ.get("OIDC_ISSUER", "http://localhost:8180/realms/agentshield")
    return lambda run_id: GatewayMCPClient(
        gateway_url=os.environ.get("GATEWAY_URL", "http://localhost:8090"),
        agent_id=AGENT_ID,
        private_key_path=key,
        issuer=issuer,
        token_url=os.environ.get("OIDC_TOKEN_URL"),
        assertion_audience=os.environ.get("OIDC_ASSERTION_AUDIENCE"),
        run_id=run_id,
    )


def create_app(store: RunStore, model_name: str, model_factory: ModelFactory, client_factory: ClientFactory,
               run_in_thread: bool = True) -> Starlette:
    def execute(run_id: str, ticket_id: str, ctx: otel_context.Context) -> None:
        token = otel_context.attach(ctx)  # continue the trace that triggered this run
        try:
            record = run_support_agent(ticket_id, model_factory(ticket_id), client_factory(run_id))
            store.finish(run_id, record.stop_reason, trace_id=record.trace_id, final_text=record.final_text,
                         turns=record.turns, events=[dataclasses.asdict(e) for e in record.events])
        except Exception as e:  # a failed run must be visible, never silent
            store.finish(run_id, "failed", trace_id=None, error=f"{type(e).__name__}: {e}")
        finally:
            otel_context.detach(token)

    async def events(request: Request) -> JSONResponse:
        body = await request.json()
        event_id, event_type = body.get("event_id"), body.get("event_type")
        ticket_id = (body.get("payload") or {}).get("ticket_id")
        if not event_id or event_type != "ticket.created" or not ticket_id:
            return JSONResponse({"error": "expected a ticket.created event with event_id and payload.ticket_id"}, status_code=400)
        run_id = uuid.uuid4().hex
        if not store.start(run_id, event_id, ticket_id, model_name):
            existing = store.find(event_id=event_id)[0]
            return JSONResponse({"run_id": existing["run_id"], "duplicate": True}, status_code=200)
        ctx = propagate.extract(dict(request.headers))
        if run_in_thread:
            threading.Thread(target=execute, args=(run_id, ticket_id, ctx), daemon=True).start()
        else:
            execute(run_id, ticket_id, ctx)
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
    kind = os.environ.get("AGENT_MODEL") or ("claude" if os.environ.get("ANTHROPIC_API_KEY") else "naive")
    return create_app(RunStore(os.environ.get("RUNS_DB", "/data/runs.db")), kind, default_model_factory(kind),
                      default_client_factory())
