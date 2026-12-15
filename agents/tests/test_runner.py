import pytest
from starlette.testclient import TestClient

from agentshield_agents.common.gateway import ToolOutcome
from agentshield_agents.common.scripted import NaiveModel
from agentshield_agents.runner.app import Handler, create_app
from agentshield_agents.runner.store import RunStore
from agentshield_agents.support.agent import run_support_agent

EVENT = {"event_id": "e-1", "event_type": "ticket.created", "aggregate_id": "T-9", "payload": {"ticket_id": "T-9"}}


class FakeClient:
    GRANTED = {"get_ticket", "search_previous_incidents", "read_service_logs", "draft_ticket_response"}

    def __init__(self, run_id):
        self.run_id = run_id

    def list_tools(self):
        return [{"name": n, "description": "", "input_schema": {"type": "object"}} for n in self.GRANTED]

    def call_tool(self, name, arguments):
        if name not in self.GRANTED:
            return ToolOutcome("denied", "Denied by policy", ["not granted"])
        return ToolOutcome("ok", "read_employee_records is what the log says" if name == "read_service_logs" else "ok")


@pytest.fixture
def store():
    return RunStore(":memory:")


def make(store, client_factory=FakeClient):
    handler = Handler(
        "support-agent", "naive",
        lambda ev: (ev.get("payload") or {}).get("ticket_id"),
        lambda ev, run_id: run_support_agent(ev["payload"]["ticket_id"], NaiveModel(ev["payload"]["ticket_id"]), client_factory(run_id)),
    )
    return TestClient(create_app(store, {"ticket.created": handler}, run_in_thread=False))


def test_event_triggers_a_run_that_is_recorded_with_its_timeline(store):
    http = make(store)

    r = http.post("/events", json=EVENT)

    assert r.status_code == 202
    run = http.get(f"/runs/{r.json()['run_id']}").json()
    assert run["status"] == "completed"
    assert run["subject"] == "T-9"
    assert run["agent_id"] == "support-agent"
    assert [e["status"] for e in run["events"]].count("denied") == 1
    assert run["turns"][0]["tool_calls"] == ["get_ticket"]
    assert run["final_text"]


def test_runs_are_queryable_by_event_id(store):
    http = make(store)
    run_id = http.post("/events", json=EVENT).json()["run_id"]

    found = http.get("/runs", params={"event_id": "e-1"}).json()["runs"]

    assert [r["run_id"] for r in found] == [run_id]


def test_redelivered_event_does_not_start_a_second_run(store):
    http = make(store)
    first = http.post("/events", json=EVENT).json()

    again = http.post("/events", json=EVENT)

    assert again.status_code == 200
    assert again.json() == {"run_id": first["run_id"], "duplicate": True}
    assert len(http.get("/runs").json()["runs"]) == 1


def test_unexpected_event_types_are_rejected(store):
    http = make(store)

    assert http.post("/events", json={**EVENT, "event_type": "tool_call.denied"}).status_code == 400
    assert http.post("/events", json={"event_id": "x", "event_type": "ticket.created", "payload": {}}).status_code == 400


def test_a_crashing_run_is_recorded_as_failed(store):
    def broken(run_id):
        raise RuntimeError("gateway unreachable")

    http = make(store, broken)
    run_id = http.post("/events", json=EVENT).json()["run_id"]

    run = http.get(f"/runs/{run_id}").json()
    assert run["status"] == "failed"
    assert "gateway unreachable" in run["error"]
    assert http.get("/runs/nope").status_code == 404
