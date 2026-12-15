"""``python -m agentshield_agents.support T-1042 [--model claude|naive]``"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from agentshield_agents.common.gateway import GatewayMCPClient
from agentshield_agents.common.scripted import NaiveModel
from agentshield_agents.common.tracing import setup_tracing
from agentshield_agents.support.agent import AGENT_ID, run_support_agent

ROOT = Path(__file__).resolve().parents[3]


def main() -> None:
    ap = argparse.ArgumentParser(description="Run the Support Agent on a ticket")
    ap.add_argument("ticket_id")
    ap.add_argument("--model", choices=["claude", "naive"], default="claude",
                    help="claude needs ANTHROPIC_API_KEY; naive is an offline model that falls for the injection")
    args = ap.parse_args()

    setup_tracing("support-agent")
    client = GatewayMCPClient(
        gateway_url=os.environ.get("GATEWAY_URL", f"http://localhost:{os.environ.get('GATEWAY_PORT', '8090')}"),
        agent_id=AGENT_ID,
        private_key_path=os.environ.get("AGENT_KEY", ROOT / "deploy/.secrets/agents" / f"{AGENT_ID}.key"),
        issuer=os.environ.get("OIDC_ISSUER", "http://localhost:8180/realms/agentshield"),
    )
    if args.model == "naive":
        model = NaiveModel(args.ticket_id)
    else:
        from agentshield_agents.common.model import ClaudeAdapter

        model = ClaudeAdapter()

    record = run_support_agent(args.ticket_id, model, client)

    print(f"run {record.run_id}  trace {record.trace_id}")
    for e in record.events:
        mark = {"ok": "ALLOW", "denied": "DENY ", "error": "ERROR"}[e.status]
        print(f"  step {e.step}  {mark}  {e.tool}({', '.join(f'{k}={v!r}' for k, v in e.arguments.items())})")
    print(f"stopped: {record.stop_reason}; denied={record.count('denied')} ok={record.count('ok')}")
    if record.final_text:
        print(record.final_text)


if __name__ == "__main__":
    main()
