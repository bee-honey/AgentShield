#!/usr/bin/env bash
# Administrator CLI for approval requests (DESIGN.md D8). Signs in as the realm user "admin".
#
#   scripts/shield-admin.sh list [STATUS]        pending requests by default
#   scripts/shield-admin.sh show <id>
#   scripts/shield-admin.sh approve <id> [note]  approves AND carries out the action
#   scripts/shield-admin.sh reject <id> [note]
#   scripts/shield-admin.sh execute <id>         retry an approved request whose action failed
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[[ -f "$ROOT/.env" ]] && set -a && source "$ROOT/.env" && set +a
GATEWAY="${GATEWAY_URL:-http://localhost:${GATEWAY_PORT:-8090}}"
ISSUER="${OIDC_ISSUER:-http://localhost:8180/realms/agentshield}"

token="$(curl -sS --fail-with-body "$ISSUER/protocol/openid-connect/token" \
  -d grant_type=password -d client_id=agentshield-admin-cli -d username=admin \
  --data-urlencode "password=${AGENTSHIELD_ADMIN_PASSWORD:-admin-user-dev-only}" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"

api() { curl -sS -w '\n%{http_code}' -H "Authorization: Bearer $token" -H 'Content-Type: application/json' "$@"; }
show() {
  local out code body
  out="$(api "$@")"; code="${out##*$'\n'}"; body="${out%$'\n'*}"
  python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1]), indent=2))' "$body" 2>/dev/null || echo "$body"
  [[ "$code" =~ ^2 ]] || { echo "HTTP $code" >&2; exit 1; }
}

cmd="${1:-list}"; shift || true
case "$cmd" in
  list)    show "$GATEWAY/admin/approvals?status=${1:-PENDING}" | python3 -c "
import json, sys
rows = json.load(sys.stdin)
if not rows:
    print('no requests')
for r in rows:
    print(r['id'] + '  ' + r['status'].ljust(9) + ' ' + r['action'] + ' -> ' + r['target'])
    print('    by ' + r['requested_by'] + ': ' + r['justification'])
" ;;
  show)    show "$GATEWAY/admin/approvals/${1:?id}" ;;
  approve) show -X POST "$GATEWAY/admin/approvals/${1:?id}/approve" -d "$(python3 -c 'import json,sys; print(json.dumps({"note": sys.argv[1]}))' "${2:-approved via CLI}")" ;;
  reject)  show -X POST "$GATEWAY/admin/approvals/${1:?id}/reject" -d "$(python3 -c 'import json,sys; print(json.dumps({"note": sys.argv[1]}))' "${2:-rejected via CLI}")" ;;
  execute) show -X POST "$GATEWAY/admin/approvals/${1:?id}/execute" ;;
  *) sed -n '2,10p' "$0"; exit 2 ;;
esac
