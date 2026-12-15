# AgentShield tool-call authorization (DESIGN.md D4).
#
# Pure function of `input`. The gateway builds the input from the verified
# token, its own registry and the agent's grant row:
#
#   {
#     "subject":   {"agent_id": "...", "agent_type": "...", "status": "ACTIVE"},
#     "tool":      {"name": "...", "risk": "low|medium|high|critical", "enabled": true},
#     "arguments": {...},
#     "grant":     {"constraints": {"<argument>": ["allowed", "values"]}},  // absent = no grant
#     "context":   {"session": {"tainted": false}}   // tainted: the session ingested untrusted content (D5)
#   }
#
# Default deny. A call is allowed only if the agent is ACTIVE, the tool is
# enabled, the agent holds an unexpired grant for it, and every argument
# constraint on that grant is satisfied.
package agentshield.authz

import rego.v1

version := "1"

default allow := false

# Positive conditions are required explicitly, so a missing or malformed input
# can never fall through to allow.
allow if {
	input.subject.status == "ACTIVE"
	input.tool.enabled == true
	has_grant
	count(deny_reasons) == 0
}

deny_reasons contains "agent is not active" if not input.subject.status == "ACTIVE"

deny_reasons contains sprintf("tool %s is not enabled", [tool_name]) if not input.tool.enabled == true

deny_reasons contains sprintf(
	"tool %s is not granted to agent %s",
	[tool_name, object.get(object.get(input, "subject", {}), "agent_id", "unknown")],
) if not has_grant

has_grant if is_object(input.grant)

tool_name := object.get(object.get(input, "tool", {}), "name", "unknown")

tool_risk := object.get(object.get(input, "tool", {}), "risk", "unknown")

# D5: once a session has read untrusted content (ticket bodies, log lines), it may
# not use high-risk tools, even ones it holds a grant for. A missing flag counts as
# tainted: unknown provenance is treated as untrusted.
deny_reasons contains sprintf("high-risk tool %s blocked: the session has ingested untrusted content", [tool_name]) if {
	tool_risk in {"high", "critical"}
	not input.context.session.tainted == false
}

# D10: the Security Analyst reads attacker-controlled content by design, so it never gets
# high-risk tools, whatever its grants say. It can only read and propose.
deny_reasons contains sprintf("security analysts may not use %s-risk tool %s", [tool_risk, tool_name]) if {
	input.subject.agent_type == "security_analyst"
	tool_risk in {"high", "critical"}
}

# A constraint lists the permitted values for one argument. A missing argument
# or a value outside the list is a violation.
deny_reasons contains sprintf(
	"argument %s=%s is outside the granted values %s",
	[arg, json.marshal(input.arguments[arg]), json.marshal(allowed)],
) if {
	some arg, allowed in input.grant.constraints
	arg in object.keys(input.arguments)
	not input.arguments[arg] in allowed
}

deny_reasons contains sprintf("argument %s is required by the grant but missing", [arg]) if {
	some arg, _ in input.grant.constraints
	not arg in object.keys(input.arguments)
}

reasons := [r | some r in deny_reasons] if count(deny_reasons) > 0

reasons := ["granted"] if {
	count(deny_reasons) == 0
	allow
}

reasons := ["denied: input incomplete"] if {
	count(deny_reasons) == 0
	not allow
}

# request_* tools only create a PENDING approval request; the effect needs a human (D8, D10).
obligations := [{"type": "propose_only", "effect": "approval_request"}] if startswith(tool_name, "request_")

default obligations := []

decision := {
	"allow": allow,
	"reasons": sort(reasons),
	"obligations": obligations,
	"risk": tool_risk,
	"policy_version": version,
}
