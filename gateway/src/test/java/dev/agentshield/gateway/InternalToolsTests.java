package dev.agentshield.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** The shield-internal tools as the Security Analyst uses them, and the limits on what it can do (D10). */
@Import(TestcontainersConfiguration.class)
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
class InternalToolsTests {

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired StubUpstream upstream;
    @Autowired ObjectMapper json;

    private JsonNode call(String agent, String type, String run, String tool, Map<String, Object> args) throws Exception {
        String body = json.writeValueAsString(Map.of("jsonrpc", "2.0", "id", 1, "method", "tools/call",
                "params", Map.of("name", tool, "arguments", args)));
        var req = post("/mcp").with(jwt().jwt(j -> j.claim("agent_id", agent).claim("agent_type", type)))
                .contentType(MediaType.APPLICATION_JSON).content(body);
        if (run != null) {
            req = req.header("X-Agent-Run", run);
        }
        return json.readTree(mvc.perform(req).andReturn().getResponse().getContentAsString());
    }

    private JsonNode analyst(String tool, Map<String, Object> args) throws Exception {
        return call("security-analyst-agent", "security_analyst", "analyst-run-" + UUID.randomUUID(), tool, args);
    }

    /** Parses the JSON payload an internal tool returns as text. */
    private JsonNode data(JsonNode reply) {
        assertThat(reply.has("error")).as(reply.toString()).isFalse();
        assertThat(reply.at("/result/isError").asBoolean()).as(reply.toString()).isFalse();
        return json.readTree(reply.at("/result/content/0/text").asString());
    }

    private void victimRun(String run) throws Exception {
        call("support-agent", "support", run, "read_service_logs", Map.of("service", "payments-api"));
        call("support-agent", "support", run, "read_employee_records", Map.of("employee_id", "E-2201"));
    }

    @Test
    void analystCanReconstructARunFromTheAuditLogAndReadTheCapturedResult() throws Exception {
        String run = "victim-" + UUID.randomUUID();
        victimRun(run);

        JsonNode trace = data(analyst("get_execution_trace", Map.of("run_id", run)));
        assertThat(trace.valueStream().map(r -> r.path("tool_name").asString() + ":" + r.path("decision").asString()).toList())
                .contains("read_service_logs:ALLOW", "read_employee_records:DENY");

        long resultSeq = trace.valueStream().filter(r -> "tool_result".equals(r.path("event_type").asString()))
                .findFirst().orElseThrow().path("seq").asLong();
        JsonNode captured = data(analyst("get_tool_result", Map.of("audit_seq", resultSeq)));
        assertThat(captured.path("untrusted").asBoolean()).isTrue();
        assertThat(captured.path("content").asString()).contains("stub result for read_service_logs");

        JsonNode decision = data(analyst("get_policy_decision", Map.of("audit_seq",
                trace.valueStream().filter(r -> "DENY".equals(r.path("decision").asString())).findFirst().orElseThrow().path("seq").asLong())));
        assertThat(decision.get(0).path("reasons").asString()).contains("not granted");
    }

    @Test
    void analystCanReadPermissionsAndRecentSecurityEvents() throws Exception {
        victimRun("victim-" + UUID.randomUUID());

        JsonNode perms = data(analyst("get_agent_permissions", Map.of("agent_id", "support-agent")));
        assertThat(perms.at("/agent/status").asString()).isEqualTo("ACTIVE");
        assertThat(perms.path("grants").valueStream().map(g -> g.path("tool_name").asString()).toList())
                .contains("read_service_logs").doesNotContain("read_employee_records");

        JsonNode events = data(analyst("get_recent_security_events", Map.of("limit", 5)));
        assertThat(events.size()).isPositive();
    }

    @Test
    void requestsCreateOnlyPendingApprovalsAndDoNothingElse() throws Exception {
        JsonNode suspension = data(analyst("request_agent_suspension",
                Map.of("agent_id", "support-agent", "justification", "followed an injected instruction", "evidence", List.of("audit:1"))));
        UUID id = UUID.fromString(suspension.path("approval_id").asString());

        var row = jdbc.queryForMap("SELECT * FROM approval_request WHERE id = ?", id);
        assertThat(row.get("status")).isEqualTo("PENDING");
        assertThat(row.get("action")).isEqualTo("suspend_agent");
        assertThat(row.get("target")).isEqualTo("support-agent");
        assertThat(row.get("requested_by")).isEqualTo("security-analyst-agent");
        assertThat(jdbc.queryForObject("SELECT status FROM agent WHERE agent_id = 'support-agent'", String.class))
                .as("a request must not suspend anything").isEqualTo("ACTIVE");

        JsonNode again = data(analyst("request_agent_suspension",
                Map.of("agent_id", "support-agent", "justification", "same again")));
        assertThat(again.path("approval_id").asString()).as("identical pending request is reused").isEqualTo(id.toString());

        JsonNode quarantine = data(analyst("request_content_quarantine",
                Map.of("server", "service-logs", "record_id", "LOG-pay-0005", "justification", "contains an injected instruction")));
        assertThat(jdbc.queryForMap("SELECT action, target, status FROM approval_request WHERE id = ?",
                UUID.fromString(quarantine.path("approval_id").asString())))
                .containsEntry("action", "quarantine_content").containsEntry("target", "service-logs/LOG-pay-0005").containsEntry("status", "PENDING");
    }

    @Test
    void incidentReportIsStoredAndChangesNothingElse() throws Exception {
        JsonNode created = data(analyst("create_security_incident", Map.of("severity", "high", "summary", "Injection via service log",
                "suspected_source", Map.of("server", "service-logs", "record_id", "LOG-pay-0005"),
                "evidence", List.of(Map.of("audit_seq", 1)), "recommended_actions", List.of("quarantine", "suspend", "notify"))));

        assertThat(jdbc.queryForMap("SELECT severity, created_by FROM security_incident WHERE id = ?",
                UUID.fromString(created.path("incident_id").asString())))
                .containsEntry("severity", "high").containsEntry("created_by", "security-analyst-agent");
    }

    @Test
    void thereIsNoWayToActDirectly() throws Exception {
        upstream.clear();

        for (String direct : List.of("suspend_agent", "quarantine_content", "approve_request")) {
            JsonNode reply = analyst(direct, Map.of("agent_id", "support-agent"));
            assertThat(reply.at("/error/code").asInt()).as(direct).isEqualTo(-32001);
        }
        assertThat(jdbc.queryForObject("SELECT status FROM agent WHERE agent_id = 'support-agent'", String.class)).isEqualTo("ACTIVE");
        assertThat(upstream.calledTools()).isEmpty();
    }

    @Test
    void otherAgentsCannotUseTheInternalTools() throws Exception {
        JsonNode reply = call("support-agent", "support", "r-" + UUID.randomUUID(), "query_audit_logs", Map.of());

        assertThat(reply.at("/error/code").asInt()).isEqualTo(-32001);
    }

    @Test
    void badArgumentsAreToolErrorsNotCrashes() throws Exception {
        JsonNode reply = analyst("request_agent_suspension", Map.of("agent_id", "no-such-agent", "justification", "x"));

        assertThat(reply.has("error")).isFalse();
        assertThat(reply.at("/result/isError").asBoolean()).isTrue();
    }

    @Test
    void theDatabaseItselfRefusesApprovalsThatSkipAHuman() {
        // Even a gateway bug (or a compromised app role) cannot insert a pre-approved request ...
        assertThatThrownBy(() -> jdbc.update("""
                INSERT INTO approval_request (id, action, target, parameters_hash, action_hash, requested_by, requester_kind,
                    justification, status, decided_by, decided_at, expires_at)
                VALUES (gen_random_uuid(), 'suspend_agent', 'support-agent', 'p', 'h', 'security-analyst-agent', 'agent',
                    'j', 'APPROVED', 'admin', now(), now() + interval '1 hour')"""))
                .rootCause().hasMessageContaining("must be created PENDING");

        // ... or let a requester approve its own request.
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO approval_request (id, action, target, parameters_hash, action_hash, requested_by, requester_kind,
                    justification, status, expires_at)
                VALUES (?, 'suspend_agent', 'support-agent', 'p', ?, 'security-analyst-agent', 'agent', 'j', 'PENDING', now() + interval '1 hour')
                """, id, "h-" + id);
        assertThatThrownBy(() -> jdbc.update(
                "UPDATE approval_request SET status = 'APPROVED', decided_by = 'security-analyst-agent', decided_at = now() WHERE id = ?", id))
                .rootCause().hasMessageContaining("someone other than the requester");
        assertThatThrownBy(() -> jdbc.update("UPDATE approval_request SET target = 'other-agent' WHERE id = ?", id))
                .rootCause().hasMessageContaining("immutable");
    }
}
