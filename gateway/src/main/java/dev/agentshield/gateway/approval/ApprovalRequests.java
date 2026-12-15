package dev.agentshield.gateway.approval;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** Creates approval requests. Requests are always PENDING; deciding them is a human's job (approval/ApprovalAdmin). */
@Service
public class ApprovalRequests {

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;

    public ApprovalRequests(JdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    /** Returns the new request's id, or the id of an identical request that is still pending. */
    public UUID propose(String action, String target, JsonNode parameters, String requestedBy, String justification,
                        JsonNode evidence, String traceId) {
        String parametersHash = ApprovalHashes.parametersHash(parameters);
        String actionHash = ApprovalHashes.actionHash(action, target, parametersHash);
        List<UUID> existing = jdbc.query("""
                SELECT id FROM approval_request
                WHERE action_hash = ? AND action = ? AND target = ? AND parameters_hash = ? AND status = 'PENDING' AND expires_at > now()
                """, (rs, i) -> rs.getObject(1, UUID.class), actionHash, action, target, parametersHash);
        if (!existing.isEmpty()) {
            return existing.get(0);
        }
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO approval_request (id, action, target, parameters, parameters_hash, action_hash, requested_by,
                    requester_kind, justification, evidence, status, expires_at, trace_id)
                VALUES (?, ?, ?, ?::jsonb, ?, ?, ?, 'agent', ?, ?::jsonb, 'PENDING', now() + interval '24 hours', ?)
                """, id, action, target, parameters.toString(), parametersHash, actionHash, requestedBy, justification,
                evidence == null ? "[]" : evidence.toString(), traceId);
        return id;
    }

    public Map<String, Object> get(UUID id) {
        return jdbc.queryForMap("SELECT * FROM approval_request WHERE id = ?", id);
    }
}
