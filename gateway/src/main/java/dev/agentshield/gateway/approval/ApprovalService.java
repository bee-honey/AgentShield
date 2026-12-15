package dev.agentshield.gateway.approval;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import dev.agentshield.gateway.audit.AuditService;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Human decisions on approval requests, and the execution of approved ones (DESIGN.md D8).
 *
 * Invariants: only a PENDING, unexpired request can be decided; the decider is a human other than
 * the requester; and nothing runs unless the stored action hash still matches the stored
 * action, target and parameters, so an approval authorizes exactly one action.
 */
@Service
public class ApprovalService {

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;
    private final AuditService audit;
    private final RemediationExecutor executor;

    public ApprovalService(JdbcTemplate jdbc, ObjectMapper json, AuditService audit, RemediationExecutor executor) {
        this.jdbc = jdbc;
        this.json = json;
        this.audit = audit;
        this.executor = executor;
    }

    private static final String COLUMNS = "id, action, target, parameters::text AS parameters, requested_by, justification, "
            + "evidence::text AS evidence, status, decided_by, decided_at, decision_note, executed_at, expires_at, created_at";

    @Transactional
    public List<Map<String, Object>> list(String status) {
        jdbc.update("UPDATE approval_request SET status = 'EXPIRED' WHERE status = 'PENDING' AND expires_at <= now()");
        return status == null
                ? jdbc.queryForList("SELECT " + COLUMNS + " FROM approval_request ORDER BY created_at DESC LIMIT 100")
                : jdbc.queryForList("SELECT " + COLUMNS + " FROM approval_request WHERE status = ? ORDER BY created_at DESC LIMIT 100", status);
    }

    public Map<String, Object> get(UUID id) {
        var rows = jdbc.queryForList("SELECT " + COLUMNS + " FROM approval_request WHERE id = ?", id);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "no such approval request");
        }
        return rows.get(0);
    }

    /** Approves a pending request and carries it out. */
    @Transactional(noRollbackFor = ResponseStatusException.class) // refusals and failures are audited, not rolled back
    public Map<String, Object> approve(UUID id, String decider, String note) {
        Map<String, Object> row = lock(id);
        if (!"PENDING".equals(row.get("status"))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "request is " + row.get("status") + ", not PENDING");
        }
        if (((java.sql.Timestamp) row.get("expires_at")).toInstant().isBefore(java.time.Instant.now())) {
            jdbc.update("UPDATE approval_request SET status = 'EXPIRED' WHERE id = ?", id);
            throw new ResponseStatusException(HttpStatus.CONFLICT, "request has expired");
        }
        verifyIntegrity(row);
        if (decider.equals(row.get("requested_by"))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "a request cannot be approved by its requester");
        }
        jdbc.update("UPDATE approval_request SET status = 'APPROVED', decided_by = ?, decided_at = now(), decision_note = ? WHERE id = ?",
                decider, note, id);
        record("approval", row, "ALLOW", "approved", decider, note);
        return runApproved(id, row, decider);
    }

    @Transactional(noRollbackFor = ResponseStatusException.class) // refusals and failures are audited, not rolled back
    public Map<String, Object> reject(UUID id, String decider, String note) {
        Map<String, Object> row = lock(id);
        if (!"PENDING".equals(row.get("status"))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "request is " + row.get("status") + ", not PENDING");
        }
        if (decider.equals(row.get("requested_by"))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "a request cannot be decided by its requester");
        }
        jdbc.update("UPDATE approval_request SET status = 'REJECTED', decided_by = ?, decided_at = now(), decision_note = ? WHERE id = ?",
                decider, note, id);
        record("approval", row, "DENY", "rejected", decider, note);
        return get(id);
    }

    /** Retries execution of an APPROVED request whose action failed earlier. */
    @Transactional(noRollbackFor = ResponseStatusException.class) // refusals and failures are audited, not rolled back
    public Map<String, Object> execute(UUID id, String actor) {
        Map<String, Object> row = lock(id);
        if (!"APPROVED".equals(row.get("status"))) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "request is " + row.get("status") + ", not APPROVED");
        }
        verifyIntegrity(row);
        return runApproved(id, row, actor);
    }

    private Map<String, Object> runApproved(UUID id, Map<String, Object> row, String actor) {
        JsonNode parameters = json.readTree((String) row.get("parameters_text"));
        try {
            executor.execute(id, (String) row.get("action"), (String) row.get("target"), parameters);
        } catch (RuntimeException e) {
            // Roll back nothing: the approval stands and can be retried. The failure is audited separately.
            record("remediation", row, "ERROR", "error", actor, String.valueOf(e.getMessage()));
            throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "approved but not executed: " + e.getMessage(), e);
        }
        jdbc.update("UPDATE approval_request SET status = 'EXECUTED', executed_at = now() WHERE id = ?", id);
        record("remediation", row, "ALLOW", "executed", actor, null);
        return get(id);
    }

    private Map<String, Object> lock(UUID id) {
        var rows = jdbc.queryForList("SELECT *, parameters::text AS parameters_text FROM approval_request WHERE id = ? FOR UPDATE", id);
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "no such approval request");
        }
        return rows.get(0);
    }

    /** The stored hash must match what is about to be done; otherwise the row was altered after it was proposed. */
    private void verifyIntegrity(Map<String, Object> row) {
        JsonNode parameters = json.readTree((String) row.get("parameters_text"));
        String parametersHash = ApprovalHashes.parametersHash(parameters);
        String expected = ApprovalHashes.actionHash((String) row.get("action"), (String) row.get("target"), parametersHash);
        if (!expected.equals(row.get("action_hash")) || !parametersHash.equals(row.get("parameters_hash"))) {
            record("approval", row, "DENY", "integrity_check_failed", null, "stored action hash does not match the action");
            throw new ResponseStatusException(HttpStatus.CONFLICT, "integrity check failed: the request no longer matches its approved hash");
        }
    }

    private void record(String type, Map<String, Object> row, String decision, String status, String actor, String note) {
        var args = json.createObjectNode().put("approval_id", String.valueOf(row.get("id"))).put("target", (String) row.get("target"))
                .put("requested_by", (String) row.get("requested_by")).put("actor", actor);
        audit.append(new AuditService.Entry(type, null, null, null, (String) row.get("trace_id"), (String) row.get("action"), args,
                decision, note == null ? List.of() : List.of(note), null, null, status, null, null));
    }
}
