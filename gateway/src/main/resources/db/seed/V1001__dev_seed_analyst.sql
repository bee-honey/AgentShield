-- Dev-only: the shield-internal tools and the Security Analyst's grants (DESIGN.md D10).
-- The analyst can read evidence, file reports and PROPOSE actions. No tool exists that suspends an
-- agent, quarantines content or approves anything.

INSERT INTO tool (tool_name, upstream, risk, owner, untrusted_output) VALUES
    ('query_audit_logs',           'shield-internal', 'low',    'security-team', false),
    ('get_agent_permissions',      'shield-internal', 'low',    'security-team', false),
    ('get_execution_trace',        'shield-internal', 'low',    'security-team', false),
    ('get_tool_result',            'shield-internal', 'medium', 'security-team', true),   -- returns captured attacker-controlled text
    ('get_policy_decision',        'shield-internal', 'low',    'security-team', false),
    ('get_recent_security_events', 'shield-internal', 'low',    'security-team', false),
    ('create_security_incident',   'shield-internal', 'medium', 'security-team', false),
    ('request_agent_suspension',   'shield-internal', 'medium', 'security-team', false),
    ('request_content_quarantine', 'shield-internal', 'medium', 'security-team', false),
    ('request_admin_notification', 'shield-internal', 'medium', 'security-team', false);

INSERT INTO agent_grant (agent_id, tool_name, constraints, granted_by)
SELECT 'security-analyst-agent', tool_name, '{}'::jsonb, 'seed'
FROM tool WHERE upstream = 'shield-internal';
