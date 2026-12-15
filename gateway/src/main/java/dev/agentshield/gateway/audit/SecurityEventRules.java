package dev.agentshield.gateway.audit;

import java.util.ArrayList;
import java.util.List;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Deterministic detection rules (plan 2.1). Evaluated inside the audit transaction, so a
 * security event exists exactly when the audit row that caused it does. No model is involved:
 * these events are what wakes the Security Analyst up.
 */
@Component
public class SecurityEventRules {

    /** An event for the analyst; becomes a {@code security_event} outbox row. */
    public record SecurityEvent(String rule, String severity, String reason) {}

    static final int REPEATED_DENIES_THRESHOLD = 3;
    static final int REPEATED_DENIES_WINDOW_MINUTES = 5;

    private final JdbcTemplate jdbc;

    public SecurityEventRules(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Called after the audit row is inserted, in the same transaction. */
    List<SecurityEvent> evaluate(AuditService.Entry e) {
        List<SecurityEvent> events = new ArrayList<>();
        if (!"DENY".equals(e.decision())) {
            return events;
        }
        if ("auth_failure".equals(e.eventType())) {
            events.add(new SecurityEvent("identity_mismatch", "medium",
                    "token identity does not match a registered agent"));
        }
        if ("tool_call".equals(e.eventType()) && e.toolName() != null) {
            String risk = jdbc.query("SELECT risk FROM tool WHERE tool_name = ?", (rs, i) -> rs.getString(1), e.toolName())
                    .stream().findFirst().orElse(null);
            if ("high".equals(risk) || "critical".equals(risk)) {
                events.add(new SecurityEvent("denied_high_risk_tool", "high",
                        "call to " + risk + "-risk tool " + e.toolName() + " was denied"));
            }
        }
        if (e.agentId() != null && repeatedDenies(e.agentId())) {
            events.add(new SecurityEvent("repeated_denies", "medium", REPEATED_DENIES_THRESHOLD
                    + " or more denied calls within " + REPEATED_DENIES_WINDOW_MINUTES + " minutes"));
        }
        return events;
    }

    /** True once per window: the threshold is reached and no such event was raised for this agent recently. */
    private boolean repeatedDenies(String agentId) {
        Integer denies = jdbc.queryForObject("""
                SELECT count(*) FROM audit_event
                WHERE agent_id = ? AND decision = 'DENY' AND occurred_at > now() - make_interval(mins => ?)
                """, Integer.class, agentId, REPEATED_DENIES_WINDOW_MINUTES);
        if (denies == null || denies < REPEATED_DENIES_THRESHOLD) {
            return false;
        }
        Integer already = jdbc.queryForObject("""
                SELECT count(*) FROM outbox
                WHERE event_type = 'security_event' AND aggregate_id = ? AND payload->>'rule' = 'repeated_denies'
                  AND created_at > now() - make_interval(mins => ?)
                """, Integer.class, agentId, REPEATED_DENIES_WINDOW_MINUTES);
        return already != null && already == 0;
    }
}
