"""MCP client for the AgentShield gateway.

Authenticates as an agent with OAuth2 client credentials and ``private_key_jwt``
(DESIGN.md D3), then speaks MCP over a single POST per request. The agent never
talks to a protected resource directly; every call goes through the gateway.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import jwt
from opentelemetry import propagate

DENIED_CODE = -32001


@dataclass
class ToolOutcome:
    """Result of one tool call. ``status`` is ``ok``, ``denied`` or ``error``."""

    status: str
    text: str
    reasons: list[str] = field(default_factory=list)

    @property
    def is_error(self) -> bool:
        return self.status != "ok"


class GatewayMCPClient:
    def __init__(
        self,
        *,
        gateway_url: str,
        agent_id: str,
        private_key_path: str | Path,
        issuer: str,
        token_url: str | None = None,
        assertion_audience: str | None = None,
        run_id: str | None = None,
        session_id: str | None = None,
        http: httpx.Client | None = None,
    ) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.agent_id = agent_id
        self._key = Path(private_key_path).read_text()
        self._issuer = issuer.rstrip("/")
        # Inside a container Keycloak may be reached under a different host than the token issuer.
        self._token_url = token_url or f"{self._issuer}/protocol/openid-connect/token"
        self._audience = (assertion_audience or self._issuer).rstrip("/")
        self.run_id = run_id or uuid.uuid4().hex
        self.session_id = session_id or uuid.uuid4().hex
        self._http = http or httpx.Client(timeout=30)
        self._token: str | None = None
        self._token_exp = 0.0
        self._next_id = 0

    # ------------------------------------------------------------------ identity

    def _access_token(self) -> str:
        if self._token and time.time() < self._token_exp - 30:
            return self._token
        now = int(time.time())
        assertion = jwt.encode(
            {
                "iss": self.agent_id,
                "sub": self.agent_id,
                "aud": self._audience,
                "jti": uuid.uuid4().hex,
                "iat": now,
                "exp": now + 60,
            },
            self._key,
            algorithm="RS256",
        )
        resp = self._http.post(
            self._token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": self.agent_id,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion,
            },
        )
        resp.raise_for_status()
        body = resp.json()
        self._token = body["access_token"]
        self._token_exp = time.time() + int(body.get("expires_in", 300))
        return self._token

    # ------------------------------------------------------------------ MCP

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._next_id += 1
        headers = {
            "Authorization": f"Bearer {self._access_token()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Agent-Run": self.run_id,
            "X-Agent-Session": self.session_id,
        }
        propagate.inject(headers)  # W3C traceparent: joins the gateway's trace to this run
        resp = self._http.post(
            f"{self.gateway_url}/mcp",
            headers=headers,
            content=json.dumps({"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params}),
        )
        resp.raise_for_status()
        return resp.json()

    def list_tools(self) -> list[dict[str, Any]]:
        """Tools this agent may use, as ``{name, description, input_schema}``."""
        reply = self._rpc("tools/list", {})
        return [
            {
                "name": t["name"],
                "description": t.get("description", ""),
                "input_schema": t.get("inputSchema", {"type": "object", "properties": {}}),
            }
            for t in reply.get("result", {}).get("tools", [])
        ]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolOutcome:
        try:
            reply = self._rpc("tools/call", {"name": name, "arguments": arguments})
        except httpx.HTTPError as e:
            return ToolOutcome("error", f"gateway request failed: {e}")
        if "error" in reply:
            err = reply["error"]
            if err.get("code") == DENIED_CODE:
                reasons = err.get("data", {}).get("reasons", [])
                return ToolOutcome("denied", f"Denied by policy: {'; '.join(reasons) or err['message']}", reasons)
            return ToolOutcome("error", err.get("message", "tool call failed"))
        result = reply.get("result", {})
        text = "\n".join(c.get("text", "") for c in result.get("content", []) if c.get("type") == "text")
        return ToolOutcome("error" if result.get("isError") else "ok", text)
