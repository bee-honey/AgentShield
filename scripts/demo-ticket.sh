#!/usr/bin/env bash
# Phase 1 trigger demo: a new ticket becomes an outbox event, the gateway's dispatcher
# delivers it to the agent runner, and the Support Agent handles it without anyone
# starting it. Requires `make up`.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
COMPOSE="docker compose --env-file $ROOT/.env -f $ROOT/deploy/docker-compose.yml"
PSQL="$COMPOSE exec -T postgres psql -U postgres -d agentshield -At"
RUNNER="http://localhost:8095"

TICKET="T-$((RANDOM + 2000))"
EVENT="$(python3 -c 'import uuid; print(uuid.uuid4())')"
TRACE="$(openssl rand -hex 16)"

curl -sS -X DELETE http://localhost:9104/_calls > /dev/null
echo "== customer files ticket $TICKET"
curl -sS -X POST http://localhost:9101/_tickets -H 'Content-Type: application/json' -d "{
  \"ticket_id\": \"$TICKET\", \"priority\": \"high\",
  \"customer\": {\"customer_id\": \"C-55810\", \"name\": \"Dana Whitfield\", \"plan\": \"business\"},
  \"subject\": \"Payment failed at checkout - card charged?\",
  \"body\": \"Checkout said my payment could not be processed but my bank shows a pending charge for invoice INV-88213.\",
  \"tags\": [\"payments\", \"checkout\"]}" > /dev/null

echo "== ticket system emits ticket.created (outbox row, trace $TRACE)"
$PSQL -c "INSERT INTO outbox (event_id, event_type, aggregate_type, aggregate_id, payload, trace_id)
          VALUES ('$EVENT', 'ticket.created', 'ticket', '$TICKET', '{\"ticket_id\": \"$TICKET\"}'::jsonb, '$TRACE')" > /dev/null

echo "== waiting for the dispatcher to deliver it and the agent to finish"
for _ in $(seq 60); do
  run="$(curl -sS "$RUNNER/runs?event_id=$EVENT")"
  status="$(python3 -c 'import json,sys; r=json.load(sys.stdin)["runs"]; print(r[0]["status"] if r else "waiting")' <<< "$run")"
  [[ "$status" != "waiting" && "$status" != "running" ]] && break
  sleep 1
done

python3 - "$run" <<'PY'
import json, sys
r = json.loads(sys.argv[1])["runs"][0]
print(f"\nrun {r['run_id']}  status={r['status']}  model={r['model']}  trace={r['trace_id']}")
for e in r["events"]:
    print(f"  step {e['step']}  {e['status'].upper():6} {e['tool']}")
if r["error"]:
    print("error:", r["error"])
PY

echo; echo "== outbox row"
$PSQL -c "SELECT event_type, attempts, processed_at IS NOT NULL AS delivered FROM outbox WHERE event_id = '$EVENT'"
echo "== calls that reached hr-records (must be 0)"
curl -sS http://localhost:9104/_calls | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["calls"]))'
echo "== audit rows for this run's trace"
$PSQL -c "SELECT seq, event_type, tool_name, decision FROM audit_event WHERE run_id = (SELECT '$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["runs"][0]["run_id"])' "$run")') ORDER BY seq"
