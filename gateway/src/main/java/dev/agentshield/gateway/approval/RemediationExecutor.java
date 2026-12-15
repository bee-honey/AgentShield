package dev.agentshield.gateway.approval;

import java.util.UUID;

import dev.agentshield.gateway.upstream.UpstreamClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Carries out an APPROVED action under the gateway's own authority (DESIGN.md D8). It is only ever
 * called by {@link ApprovalService} after the approval's integrity has been verified; agents have
 * no path to it.
 */
@Component
public class RemediationExecutor {

    private static final Logger log = LoggerFactory.getLogger(RemediationExecutor.class);

    private final JdbcTemplate jdbc;
    private final UpstreamClient upstream;
    private final ObjectMapper json;

    public RemediationExecutor(JdbcTemplate jdbc, UpstreamClient upstream, ObjectMapper json) {
        this.jdbc = jdbc;
        this.upstream = upstream;
        this.json = json;
    }

    /** Throws if the action cannot be carried out; the approval then stays APPROVED so it can be retried. */
    public void execute(UUID approvalId, String action, String target, JsonNode parameters) {
        switch (action) {
            case "suspend_agent" -> {
                int n = jdbc.update("UPDATE agent SET status = 'SUSPENDED', status_reason = ?, updated_at = now() WHERE agent_id = ?",
                        "approved remediation " + approvalId, target);
                if (n != 1) {
                    throw new IllegalStateException("no such agent: " + target);
                }
            }
            case "quarantine_content" -> upstream.adminPost(parameters.path("server").asString(), "/_quarantine",
                    json.createObjectNode().put("record_id", parameters.path("record_id").asString()));
            case "notify_admin" -> {
                log.warn("ADMIN NOTIFICATION (approval {}): {}", approvalId, parameters.path("message").asString());
                jdbc.update("""
                        INSERT INTO outbox (event_id, event_type, aggregate_type, aggregate_id, payload)
                        VALUES (gen_random_uuid(), 'admin.notification', 'approval_request', ?, ?::jsonb)
                        """, approvalId.toString(), json.createObjectNode().put("message", parameters.path("message").asString()).toString());
            }
            default -> throw new IllegalStateException("unknown remediation action " + action);
        }
    }
}
