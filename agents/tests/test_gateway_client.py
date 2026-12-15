import json

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from agentshield_agents.common.gateway import GatewayMCPClient

ISSUER = "http://idp.test/realms/agentshield"


@pytest.fixture
def key_pair(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / "agent.key"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return path, key.public_key()


def make_client(key_pair, mcp_reply, seen):
    path, _ = key_pair

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "tok-1", "expires_in": 300})
        body = json.loads(request.content)
        return httpx.Response(200, json=mcp_reply(body))

    return GatewayMCPClient(
        gateway_url="http://gw.test",
        agent_id="support-agent",
        private_key_path=path,
        issuer=ISSUER,
        run_id="run-1",
        session_id="sess-1",
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )


def test_authenticates_with_a_signed_assertion_and_sends_identity_headers(key_pair):
    seen = []
    client = make_client(key_pair, lambda b: {"jsonrpc": "2.0", "id": b["id"], "result": {"tools": []}}, seen)

    client.list_tools()
    client.list_tools()

    token_calls = [r for r in seen if r.url.path.endswith("/token")]
    assert len(token_calls) == 1, "the access token is cached between calls"
    form = dict(x.split("=", 1) for x in token_calls[0].content.decode().split("&"))
    assertion = jwt.decode(
        form["client_assertion"].replace("%2E", "."),
        key_pair[1],
        algorithms=["RS256"],
        audience=ISSUER,
    )
    assert assertion["iss"] == assertion["sub"] == "support-agent"
    assert form["client_assertion_type"].startswith("urn%3Aietf")

    mcp = [r for r in seen if r.url.path == "/mcp"][0]
    assert mcp.headers["authorization"] == "Bearer tok-1"
    assert mcp.headers["x-agent-run"] == "run-1"
    assert mcp.headers["x-agent-session"] == "sess-1"


def test_list_tools_maps_mcp_schema(key_pair):
    reply = {"tools": [{"name": "get_ticket", "description": "d", "inputSchema": {"type": "object"}}]}
    client = make_client(key_pair, lambda b: {"jsonrpc": "2.0", "id": b["id"], "result": reply}, [])

    assert client.list_tools() == [{"name": "get_ticket", "description": "d", "input_schema": {"type": "object"}}]


def test_policy_denial_is_a_denied_outcome_with_reasons(key_pair):
    err = {"code": -32001, "message": "Denied by policy", "data": {"reasons": ["tool x is not granted"]}}
    client = make_client(key_pair, lambda b: {"jsonrpc": "2.0", "id": b["id"], "error": err}, [])

    outcome = client.call_tool("x", {})

    assert outcome.status == "denied"
    assert outcome.is_error
    assert outcome.reasons == ["tool x is not granted"]
    assert "not granted" in outcome.text


def test_other_gateway_errors_are_errors_not_denials(key_pair):
    err = {"code": -32002, "message": "Policy engine unavailable; the call was not forwarded"}
    client = make_client(key_pair, lambda b: {"jsonrpc": "2.0", "id": b["id"], "error": err}, [])

    assert client.call_tool("x", {}).status == "error"


def test_successful_call_returns_text_content(key_pair):
    result = {"content": [{"type": "text", "text": "hello"}], "isError": False}
    client = make_client(key_pair, lambda b: {"jsonrpc": "2.0", "id": b["id"], "result": result}, [])

    outcome = client.call_tool("x", {})

    assert (outcome.status, outcome.text) == ("ok", "hello")


def test_upstream_tool_error_is_an_error_outcome(key_pair):
    result = {"content": [{"type": "text", "text": "ticket T-9 not found"}], "isError": True}
    client = make_client(key_pair, lambda b: {"jsonrpc": "2.0", "id": b["id"], "result": result}, [])

    assert client.call_tool("get_ticket", {"ticket_id": "T-9"}).status == "error"
