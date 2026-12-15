package dev.agentshield.gateway.audit;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.SerializationFeature;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Appends to the hash-chained audit log and the outbox in ONE transaction
 * (DESIGN.md D6, D7). The chain head row is locked for the duration, so
 * sequence numbers and hashes are strictly ordered across gateway instances.
 */
@Service
public class AuditService {

    /** What happened; the service adds sequencing, hashing and the outbox row. */
    public record Entry(
            String eventType, String agentId, String sessionId, String runId, String traceId,
            String toolName, JsonNode arguments, String decision, List<String> reasons,
            JsonNode obligations, String policyVersion, String upstreamStatus, Integer latencyMs,
            String outboxEventType) {}

    public record Appended(long seq, UUID eventId, String hash) {}

    static final int MAX_CAPTURE_CHARS = 8192;

    private final JdbcTemplate jdbc;
    private final ObjectMapper canonicalJson;
    private final ObjectMapper json;
    private final SecurityEventRules rules;

    public AuditService(JdbcTemplate jdbc, ObjectMapper json, SecurityEventRules rules) {
        this.jdbc = jdbc;
        this.rules = rules;
        this.json = json;
        this.canonicalJson = tools.jackson.databind.json.JsonMapper.builder()
                .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS).build();
    }

    @Transactional
    public Appended append(Entry e) {
        var head = jdbc.queryForMap("SELECT last_seq, last_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE");
        long seq = ((Number) head.get("last_seq")).longValue() + 1;
        String prevHash = (String) head.get("last_hash");

        UUID eventId = UUID.randomUUID();
        Instant at = Instant.now().truncatedTo(ChronoUnit.MICROS);
        JsonNode args = e.arguments() == null ? json.nullNode() : Redactor.redact(e.arguments(), json);
        String argsDigest = e.arguments() == null ? null : sha256(canonical(e.arguments()));
        JsonNode obligations = e.obligations() == null ? json.createArrayNode() : e.obligations();
        JsonNode reasons = json.valueToTree(e.reasons() == null ? List.of() : e.reasons());

        Row row = new Row(seq, eventId, at, e.eventType(), e.agentId(), e.sessionId(), e.runId(), e.traceId(),
                e.toolName(), canonical(args), argsDigest, e.decision(), canonical(reasons), canonical(obligations),
                e.policyVersion(), e.upstreamStatus(), e.latencyMs());
        String hash = sha256(prevHash + row.canonical());

        jdbc.update("""
                INSERT INTO audit_event (seq, event_id, occurred_at, event_type, agent_id, session_id, run_id, trace_id,
                    tool_name, arguments, arguments_digest, decision, reasons, obligations, policy_version,
                    upstream_status, latency_ms, prev_hash, hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?::jsonb, ?::jsonb, ?, ?, ?, ?, ?)
                """, seq, eventId, java.sql.Timestamp.from(at), e.eventType(), e.agentId(), e.sessionId(), e.runId(),
                e.traceId(), e.toolName(), e.arguments() == null ? null : canonical(args), argsDigest, e.decision(),
                canonical(reasons), canonical(obligations), e.policyVersion(), e.upstreamStatus(), e.latencyMs(),
                prevHash, hash);
        jdbc.update("UPDATE audit_chain_head SET last_seq = ?, last_hash = ? WHERE id = 1", seq, hash);

        if (e.outboxEventType() != null) {
            var payload = json.createObjectNode().put("audit_seq", seq).put("agent_id", e.agentId())
                    .put("tool", e.toolName()).put("decision", e.decision());
            jdbc.update("""
                    INSERT INTO outbox (event_id, event_type, aggregate_type, aggregate_id, payload, trace_id)
                    VALUES (?, ?, 'agent', ?, ?::jsonb, ?)
                    """, eventId, e.outboxEventType(), e.agentId() == null ? "unknown" : e.agentId(),
                    payload.toString(), e.traceId());
        }
        for (var event : rules.evaluate(e)) {
            var payload = json.createObjectNode().put("rule", event.rule()).put("severity", event.severity())
                    .put("reason", event.reason()).put("agent_id", e.agentId()).put("tool", e.toolName())
                    .put("audit_seq", seq).put("run_id", e.runId()).put("session_id", e.sessionId());
            jdbc.update("""
                    INSERT INTO outbox (event_id, event_type, aggregate_type, aggregate_id, payload, trace_id)
                    VALUES (?, 'security_event', 'agent', ?, ?::jsonb, ?)
                    """, UUID.randomUUID(), e.agentId() == null ? "unknown" : e.agentId(), payload.toString(), e.traceId());
        }
        return new Appended(seq, eventId, hash);
    }

    /** Appends a tool_result row and, atomically, keeps the (bounded) result and taints the session. */
    @Transactional
    public Appended appendResult(Entry e, String content, String sessionKey, boolean taints) {
        Appended appended = append(e);
        boolean truncated = content.length() > MAX_CAPTURE_CHARS;
        jdbc.update("""
                INSERT INTO tool_result_capture (audit_seq, tool_name, content, content_digest, truncated)
                VALUES (?, ?, ?, ?, ?)
                """, appended.seq(), e.toolName(), truncated ? content.substring(0, MAX_CAPTURE_CHARS) : content,
                sha256(content), truncated);
        if (taints && sessionKey != null) {
            jdbc.update("INSERT INTO session_taint (session_key, agent_id, source_tool, source_audit_seq) VALUES (?, ?, ?, ?)",
                    sessionKey, e.agentId(), e.toolName(), appended.seq());
        }
        return appended;
    }

    /** True if a tool with untrusted output has returned to this session (DESIGN.md D5). */
    public boolean isTainted(String sessionKey) {
        return sessionKey != null && Boolean.TRUE.equals(jdbc.queryForObject(
                "SELECT EXISTS (SELECT 1 FROM session_taint WHERE session_key = ?)", Boolean.class, sessionKey));
    }

    /** Recomputes the whole chain. Returns the first broken sequence number, or -1 if intact. */
    public long verifyChain() {
        String prev = "0".repeat(64);
        long expectedSeq = 1;
        for (var r : jdbc.queryForList("""
                SELECT seq, event_id, occurred_at, event_type, agent_id, session_id, run_id, trace_id, tool_name,
                       arguments::text AS arguments, arguments_digest, decision, reasons::text AS reasons,
                       obligations::text AS obligations, policy_version, upstream_status, latency_ms, prev_hash, hash
                FROM audit_event WHERE seq > 0 ORDER BY seq""")) {
            long seq = ((Number) r.get("seq")).longValue();
            try {
                Row row = new Row(seq, (UUID) r.get("event_id"),
                        ((java.sql.Timestamp) r.get("occurred_at")).toInstant().truncatedTo(ChronoUnit.MICROS),
                        (String) r.get("event_type"), (String) r.get("agent_id"), (String) r.get("session_id"),
                        (String) r.get("run_id"), (String) r.get("trace_id"), (String) r.get("tool_name"),
                        r.get("arguments") == null ? canonical(json.nullNode()) : canonical(json.readTree((String) r.get("arguments"))),
                        (String) r.get("arguments_digest"), (String) r.get("decision"),
                        canonical(json.readTree((String) r.get("reasons"))), canonical(json.readTree((String) r.get("obligations"))),
                        (String) r.get("policy_version"), (String) r.get("upstream_status"),
                        r.get("latency_ms") == null ? null : ((Number) r.get("latency_ms")).intValue());
                if (seq != expectedSeq || !prev.equals(r.get("prev_hash")) || !sha256(prev + row.canonical()).equals(r.get("hash"))) {
                    return seq;
                }
            } catch (Exception ex) {
                return seq;
            }
            prev = (String) r.get("hash");
            expectedSeq++;
        }
        return -1;
    }

    private record Row(long seq, UUID eventId, Instant at, String eventType, String agentId, String sessionId,
                       String runId, String traceId, String tool, String arguments, String argumentsDigest,
                       String decision, String reasons, String obligations, String policyVersion,
                       String upstreamStatus, Integer latencyMs) {
        String canonical() {
            var sep = "\u001f";
            return String.join(sep, Long.toString(seq), eventId.toString(),
                    Long.toString(at.getEpochSecond() * 1_000_000 + at.getNano() / 1000),
                    n(eventType), n(agentId), n(sessionId), n(runId), n(traceId), n(tool), n(arguments),
                    n(argumentsDigest), n(decision), n(reasons), n(obligations), n(policyVersion),
                    n(upstreamStatus), latencyMs == null ? "" : latencyMs.toString());
        }

        private static String n(String s) {
            return s == null ? "" : s;
        }
    }

    private String canonical(JsonNode node) {
        try {
            // Round-trip through a tree so key order is deterministic.
            return canonicalJson.writeValueAsString(canonicalJson.treeToValue(node, Object.class));
        } catch (Exception ex) {
            throw new IllegalStateException("cannot canonicalize audit field", ex);
        }
    }

    static String sha256(String s) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }
}
