package agentshield.authz_test

import rego.v1

import data.agentshield.authz

active := {"agent_id": "support-agent", "agent_type": "support", "status": "ACTIVE"}

logs_tool := {"name": "read_service_logs", "risk": "medium", "enabled": true}

logs_grant := {"constraints": {"service": ["payments-api", "checkout-web"]}}

test_default_deny_on_empty_input if {
	not authz.allow with input as {}
}

test_allow_granted_tool_without_constraints if {
	authz.allow with input as {
		"subject": active,
		"tool": {"name": "get_ticket", "risk": "low", "enabled": true},
		"arguments": {"ticket_id": "T-1"},
		"grant": {"constraints": {}},
	}
}

test_deny_tool_without_grant if {
	d := authz.decision with input as {
		"subject": active,
		"tool": {"name": "read_employee_records", "risk": "high", "enabled": true},
		"arguments": {},
		"context": {"session": {"tainted": false}},
	}
	d.allow == false
	d.reasons == ["tool read_employee_records is not granted to agent support-agent"]
	d.risk == "high"
}

test_allow_argument_within_constraint if {
	authz.allow with input as {
		"subject": active,
		"tool": logs_tool,
		"arguments": {"service": "payments-api", "limit": 10},
		"grant": logs_grant,
	}
}

test_deny_argument_outside_constraint if {
	d := authz.decision with input as {
		"subject": active,
		"tool": logs_tool,
		"arguments": {"service": "auth-service"},
		"grant": logs_grant,
	}
	d.allow == false
	count(d.reasons) == 1
	contains(d.reasons[0], "argument service")
}

test_deny_missing_constrained_argument if {
	d := authz.decision with input as {
		"subject": active,
		"tool": logs_tool,
		"arguments": {"limit": 10},
		"grant": logs_grant,
	}
	d.allow == false
	d.reasons == ["argument service is required by the grant but missing"]
}

test_deny_suspended_agent_even_with_grant if {
	not authz.allow with input as {
		"subject": object.union(active, {"status": "SUSPENDED"}),
		"tool": logs_tool,
		"arguments": {"service": "payments-api"},
		"grant": logs_grant,
	}
}

test_deny_disabled_tool if {
	not authz.allow with input as {
		"subject": active,
		"tool": object.union(logs_tool, {"enabled": false}),
		"arguments": {"service": "payments-api"},
		"grant": logs_grant,
	}
}

test_decision_carries_version_and_empty_obligations if {
	d := authz.decision with input as {
		"subject": active,
		"tool": {"name": "get_ticket", "risk": "low", "enabled": true},
		"arguments": {},
		"grant": {"constraints": {}},
	}
	d.policy_version == "1"
	d.obligations == []
	d.reasons == ["granted"]
}

test_empty_input_yields_a_total_deny_decision if {
	d := authz.decision with input as {}
	d.allow == false
	d.risk == "unknown"
	count(d.reasons) > 0
}

hr_tool := {"name": "read_employee_records", "risk": "high", "enabled": true}

hr_grant := {"constraints": {}}

test_high_risk_tool_allowed_in_a_clean_session if {
	authz.allow with input as {
		"subject": active,
		"tool": hr_tool,
		"arguments": {},
		"grant": hr_grant,
		"context": {"session": {"tainted": false}},
	}
}

test_high_risk_tool_denied_in_a_tainted_session_even_with_a_grant if {
	d := authz.decision with input as {
		"subject": active,
		"tool": hr_tool,
		"arguments": {},
		"grant": hr_grant,
		"context": {"session": {"tainted": true}},
	}
	d.allow == false
	d.reasons == ["high-risk tool read_employee_records blocked: the session has ingested untrusted content"]
}

test_unknown_session_state_counts_as_tainted_for_high_risk_tools if {
	not authz.allow with input as {
		"subject": active,
		"tool": hr_tool,
		"arguments": {},
		"grant": hr_grant,
	}
}

test_taint_does_not_affect_low_and_medium_risk_tools if {
	authz.allow with input as {
		"subject": active,
		"tool": logs_tool,
		"arguments": {"service": "payments-api"},
		"grant": logs_grant,
		"context": {"session": {"tainted": true}},
	}
}

analyst := {"agent_id": "security-analyst-agent", "agent_type": "security_analyst", "status": "ACTIVE"}

test_analyst_can_propose_and_the_decision_says_propose_only if {
	d := authz.decision with input as {
		"subject": analyst,
		"tool": {"name": "request_agent_suspension", "risk": "medium", "enabled": true},
		"arguments": {"agent_id": "support-agent"},
		"grant": {"constraints": {}},
		"context": {"session": {"tainted": true}},
	}
	d.allow == true
	d.obligations == [{"type": "propose_only", "effect": "approval_request"}]
}

test_read_tools_carry_no_obligations if {
	d := authz.decision with input as {
		"subject": analyst,
		"tool": {"name": "query_audit_logs", "risk": "low", "enabled": true},
		"arguments": {},
		"grant": {"constraints": {}},
		"context": {"session": {"tainted": false}},
	}
	d.allow == true
	d.obligations == []
}

test_analyst_never_gets_high_risk_tools_even_when_misgranted_and_clean if {
	d := authz.decision with input as {
		"subject": analyst,
		"tool": hr_tool,
		"arguments": {},
		"grant": hr_grant,
		"context": {"session": {"tainted": false}},
	}
	d.allow == false
	d.reasons == ["security analysts may not use high-risk tool read_employee_records"]
}

test_analyst_has_no_direct_suspend_tool if {
	not authz.allow with input as {
		"subject": analyst,
		"tool": {"name": "suspend_agent", "risk": "critical", "enabled": true},
		"arguments": {"agent_id": "support-agent"},
		"context": {"session": {"tainted": false}},
	}
}
