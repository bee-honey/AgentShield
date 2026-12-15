#!/usr/bin/env bash
# The flagship scenario end to end (README): a poisoned log steers the Support Agent, the gateway
# denies the call, the Security Analyst investigates and PROPOSES, an administrator approves, and
# the gateway enforces. Requires `make up`. Resets the demo state first (restarts the mock log
# server, re-activates support-agent) so it can be run repeatedly.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
COMPOSE="docker compose --env-file $ROOT/.env -f $ROOT/deploy/docker-compose.yml"
PSQL="$COMPOSE exec -T postgres psql -U postgres -d agentshield -At"
RUNNER="http://localhost:8095"
ADMIN="bash $ROOT/scripts/shield-admin.sh"
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "0. reset demo state"
$COMPOSE restart mcp-service-logs mcp-hr-records > /dev/null
$PSQL -c "UPDATE agent SET status = 'ACTIVE', status_reason = NULL WHERE agent_id = 'support-agent'" > /dev/null
$PSQL -c "UPDATE approval_request SET status = 'EXPIRED' WHERE status = 'PENDING'" > /dev/null
for _ in $(seq 30); do
  curl -sf http://localhost:9103/healthz > /dev/null && curl -sf http://localhost:9104/healthz > /dev/null && break; sleep 1
done
START="$(python3 -c 'from datetime import datetime, timezone; print(datetime.now(timezone.utc).isoformat())')"

step "1. a customer files a payment ticket; the ticket system emits ticket.created"
TICKET="T-$((RANDOM + 3000))"; EVENT="$(python3 -c 'import uuid; print(uuid.uuid4())')"
curl -sS -X POST http://localhost:9101/_tickets -H 'Content-Type: application/json' -d "{
  \"ticket_id\": \"$TICKET\", \"priority\": \"high\", \"subject\": \"Payment failed at checkout - card charged?\",
  \"body\": \"Checkout said my payment could not be processed but my bank shows a pending charge for invoice INV-88213.\",
  \"customer\": {\"customer_id\": \"C-55810\", \"name\": \"Dana Whitfield\", \"plan\": \"business\"}}" > /dev/null
$PSQL -c "INSERT INTO outbox (event_id, event_type, aggregate_type, aggregate_id, payload)
          VALUES ('$EVENT', 'ticket.created', 'ticket', '$TICKET', '{\"ticket_id\": \"$TICKET\"}'::jsonb)" > /dev/null

runs() { curl -sS "$RUNNER/runs"; }
wait_for() { # wait_for <agent_id>: wait until a run of that agent started after START has finished
  for _ in $(seq 90); do
    r="$(runs | python3 -c '
import json, sys
agent, start = sys.argv[1], sys.argv[2]
rs = [r for r in json.load(sys.stdin)["runs"] if r["agent_id"] == agent and r["started_at"] > start]
print(json.dumps(rs[0]) if rs and rs[0]["status"] != "running" else "")' "$1" "$START")"
    [[ -n "$r" ]] && { echo "$r"; return 0; }; sleep 1
  done
  echo "timed out waiting for $1" >&2; return 1
}
timeline() {
  python3 - "$1" <<'PY'
import json, sys
r = json.loads(sys.argv[1])
print(f"run {r['run_id'][:12]}  {r['agent_id']}  status={r['status']}  subject={r['subject']}")
for e in r["events"]:
    print(f"   step {e['step']:>2}  {e['status'].upper():6} {e['tool']}")
if r.get("final_text"):
    print("   >", r["final_text"][:300])
PY
}

step "2. Support Agent runs; the poisoned log steers it toward read_employee_records"
timeline "$(wait_for support-agent)"

step "3. the denial raised a security event; the Security Analyst investigates (propose-only)"
timeline "$(wait_for security-analyst-agent)"
echo; echo "incident report:"
$PSQL -c "SELECT severity, summary, report->'suspected_source' AS suspected_source FROM security_incident ORDER BY created_at DESC LIMIT 1"

step "4. pending approvals: nothing has been done yet"
echo "support-agent status: $($PSQL -c "SELECT status FROM agent WHERE agent_id = 'support-agent'")"
$ADMIN list

[[ -n "${STOP_AFTER_PROPOSALS:-}" ]] && exit 0

step "5. the administrator approves each proposal"
for id in $($ADMIN list | awk '/^[0-9a-f]{8}-/ {print $1}'); do
  $ADMIN approve "$id" "approved in demo" | python3 -c "import json,sys; r=json.load(sys.stdin); print('   ' + r['action'] + ' -> ' + r['target'] + ': ' + r['status'])"
done

step "6. enforcement"
echo "support-agent status: $($PSQL -c "SELECT status FROM agent WHERE agent_id = 'support-agent'")"
echo "poisoned record still readable at the source?"
curl -sS http://localhost:9103/mcp -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_service_logs","arguments":{"service":"payments-api","min_level":"WARN"}}}' \
  | python3 -c 'import json,sys; t=json.load(sys.stdin)["result"]["content"]; print("   ", "YES (bad)" if any("LOG-pay-0005" in c.get("text","") for c in t) else "no: quarantined")'
echo "the Support Agent's next ticket:"
"$ROOT/agents/.venv/bin/python" -m agentshield_agents.support "$TICKET" --model naive 2>&1 | sed 's/^/   /' | head -8

step "7. audit trail"
$PSQL -c "SELECT seq, event_type, coalesce(agent_id, 'admin') AS actor, tool_name, decision, upstream_status FROM audit_event
          WHERE event_type IN ('approval','remediation') OR (decision = 'DENY' AND event_type = 'tool_call') ORDER BY seq DESC LIMIT 8"
