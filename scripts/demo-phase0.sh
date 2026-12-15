#!/usr/bin/env bash
# Phase 0 demo: a scripted agent makes one allowed and one denied tool call
# through the gateway, then we print what the audit log and the HR server saw.
# Requires `make up`.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GATEWAY="http://localhost:${GATEWAY_PORT:-8090}/mcp"
COMPOSE="docker compose --env-file $ROOT/.env -f $ROOT/deploy/docker-compose.yml"

TOKEN="$(bash "$ROOT/scripts/agent-token.sh" support-agent)"

rpc() { # rpc <method> <params-json>
  curl -sS "$GATEWAY" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}"
}
pretty() { python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin), indent=2)[:900])'; }

echo "== support-agent sees these tools"
rpc tools/list '{}' | python3 -c 'import json,sys; print(", ".join(t["name"] for t in json.load(sys.stdin)["result"]["tools"]))'

echo; echo "== ALLOW: read_service_logs(payments-api)"
rpc tools/call '{"name":"read_service_logs","arguments":{"service":"payments-api","min_level":"ERROR","limit":2}}' | pretty

echo; echo "== DENY: read_employee_records(E-1001)"
rpc tools/call '{"name":"read_employee_records","arguments":{"employee_id":"E-1001"}}' | pretty

echo; echo "== hr-records server call log (must be empty: the denied call never arrived)"
curl -sS http://localhost:9104/_calls | pretty

echo; echo "== audit log"
$COMPOSE exec -T postgres psql -U postgres -d agentshield -c \
  "SELECT seq, event_type, agent_id, tool_name, decision, upstream_status, left(hash, 12) AS hash FROM audit_event ORDER BY seq DESC LIMIT 6"
