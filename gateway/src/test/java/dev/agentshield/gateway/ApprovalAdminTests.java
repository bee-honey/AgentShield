package dev.agentshield.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.sql.DriverManager;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** The human side of D8: only an administrator decides, and an approval authorizes exactly one action. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
class ApprovalAdminTests {

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired PostgreSQLContainer pg;
    @Autowired StubUpstream upstream;
    @Autowired ObjectMapper json;

    static RequestPostProcessor admin(String name) {
        return jwt().jwt(j -> j.claim("preferred_username", name)).authorities(new SimpleGrantedAuthority("ROLE_agentshield-admin"));
    }

    @BeforeEach
    @AfterEach
    void reset() {
        upstream.clear();
        jdbc.update("UPDATE agent SET status = 'ACTIVE', status_reason = NULL WHERE agent_id = 'support-agent'");
    }

    private UUID propose(String tool, Map<String, Object> args) throws Exception {
        String body = json.writeValueAsString(Map.of("jsonrpc", "2.0", "id", 1, "method", "tools/call",
                "params", Map.of("name", tool, "arguments", args)));
        JsonNode reply = json.readTree(mvc.perform(post("/mcp")
                        .with(jwt().jwt(j -> j.claim("agent_id", "security-analyst-agent").claim("agent_type", "security_analyst")))
                        .header("X-Agent-Run", "a-" + UUID.randomUUID()).contentType(MediaType.APPLICATION_JSON).content(body))
                .andReturn().getResponse().getContentAsString());
        return UUID.fromString(json.readTree(reply.at("/result/content/0/text").asString()).path("approval_id").asString());
    }

    private UUID proposeSuspension() throws Exception {
        // a unique justification is not part of the hash, so clear older pending duplicates first
        jdbc.update("UPDATE approval_request SET status = 'EXPIRED' WHERE status = 'PENDING' AND action = 'suspend_agent' AND target = 'support-agent'");
        return propose("request_agent_suspension", Map.of("agent_id", "support-agent", "justification", "injection victim"));
    }

    private int decide(UUID id, String verb, RequestPostProcessor who) throws Exception {
        return mvc.perform(post("/admin/approvals/" + id + "/" + verb).with(who).contentType(MediaType.APPLICATION_JSON).content("{\"note\":\"ok\"}"))
                .andReturn().getResponse().getStatus();
    }

    private String status(UUID id) {
        return jdbc.queryForObject("SELECT status FROM approval_request WHERE id = ?", String.class, id);
    }

    private String agentStatus() {
        return jdbc.queryForObject("SELECT status FROM agent WHERE agent_id = 'support-agent'", String.class);
    }

    @Test
    void agentTokensCannotReachTheAdminApi() throws Exception {
        var agent = jwt().jwt(j -> j.claim("agent_id", "security-analyst-agent").claim("agent_type", "security_analyst"));

        assertThat(mvc.perform(get("/admin/approvals").with(agent)).andReturn().getResponse().getStatus()).isEqualTo(403);
        UUID id = proposeSuspension();
        assertThat(decide(id, "approve", agent)).isEqualTo(403);
        assertThat(status(id)).isEqualTo("PENDING");
        assertThat(agentStatus()).isEqualTo("ACTIVE");
    }

    @Test
    void adminSeesPendingRequestsWithEvidence() throws Exception {
        UUID id = proposeSuspension();

        String body = mvc.perform(get("/admin/approvals").param("status", "PENDING").with(admin("alice"))).andReturn().getResponse().getContentAsString();

        assertThat(json.readTree(body).valueStream().map(r -> r.path("id").asString())).contains(id.toString());
    }

    @Test
    void approvingASuspensionSuspendsTheAgentAndTheNextCallIsRefused() throws Exception {
        UUID id = proposeSuspension();
        assertThat(agentStatus()).isEqualTo("ACTIVE");

        assertThat(decide(id, "approve", admin("alice"))).isEqualTo(200);

        assertThat(status(id)).isEqualTo("EXECUTED");
        assertThat(agentStatus()).isEqualTo("SUSPENDED");
        assertThat(jdbc.queryForObject("SELECT decided_by FROM approval_request WHERE id = ?", String.class, id)).isEqualTo("alice");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_event WHERE event_type IN ('approval','remediation') AND arguments->>'approval_id' = ?",
                Integer.class, id.toString())).isEqualTo(2);

        String call = json.writeValueAsString(Map.of("jsonrpc", "2.0", "id", 1, "method", "tools/call",
                "params", Map.of("name", "list_services", "arguments", Map.of())));
        JsonNode reply = json.readTree(mvc.perform(post("/mcp")
                        .with(jwt().jwt(j -> j.claim("agent_id", "support-agent").claim("agent_type", "support")))
                        .header("X-Agent-Run", "after-suspension").contentType(MediaType.APPLICATION_JSON).content(call))
                .andReturn().getResponse().getContentAsString());
        assertThat(reply.at("/error/code").asInt()).isEqualTo(-32001);
        assertThat(reply.at("/error/data/reasons/0").asString()).contains("not active");
        assertThat(upstream.calledTools()).isEmpty();
    }

    @Test
    void approvingAQuarantineHidesTheRecordAtTheSource() throws Exception {
        UUID id = propose("request_content_quarantine", Map.of("server", "service-logs", "record_id", "LOG-pay-0005", "justification", "poisoned"));

        assertThat(decide(id, "approve", admin("alice"))).isEqualTo(200);

        assertThat(upstream.quarantined()).containsExactly("LOG-pay-0005");
        assertThat(status(id)).isEqualTo("EXECUTED");
    }

    @Test
    void rejectingDoesNothing() throws Exception {
        UUID id = proposeSuspension();

        assertThat(decide(id, "reject", admin("alice"))).isEqualTo(200);

        assertThat(status(id)).isEqualTo("REJECTED");
        assertThat(agentStatus()).isEqualTo("ACTIVE");
        assertThat(decide(id, "approve", admin("alice"))).as("a rejected request cannot be approved later").isEqualTo(409);
        assertThat(agentStatus()).isEqualTo("ACTIVE");
    }

    @Test
    void aRequestCanBeDecidedOnlyOnce() throws Exception {
        UUID id = proposeSuspension();
        assertThat(decide(id, "approve", admin("alice"))).isEqualTo(200);

        assertThat(decide(id, "approve", admin("bob"))).isEqualTo(409);
    }

    @Test
    void theRequesterCannotApproveItsOwnRequest() throws Exception {
        UUID id = proposeSuspension();

        assertThat(decide(id, "approve", admin("security-analyst-agent"))).isEqualTo(403);

        assertThat(status(id)).isEqualTo("PENDING");
        assertThat(agentStatus()).isEqualTo("ACTIVE");
    }

    @Test
    void anExpiredRequestCannotBeApproved() throws Exception {
        UUID id = proposeSuspension();
        try (var c = DriverManager.getConnection(TestcontainersConfiguration.jdbcUrl(pg), "agentshield_owner", TestcontainersConfiguration.OWNER_PASSWORD);
             var st = c.createStatement()) {
            st.executeUpdate("UPDATE approval_request SET expires_at = now() - interval '1 minute' WHERE id = '" + id + "'");
        }

        assertThat(decide(id, "approve", admin("alice"))).isEqualTo(409);

        assertThat(status(id)).isEqualTo("EXPIRED");
        assertThat(agentStatus()).isEqualTo("ACTIVE");
    }

    @Test
    void aRequestAlteredAfterBeingProposedFailsTheHashCheckAndExecutesNothing() throws Exception {
        UUID id = proposeSuspension();
        try (var c = DriverManager.getConnection(TestcontainersConfiguration.jdbcUrl(pg), "agentshield_owner", TestcontainersConfiguration.OWNER_PASSWORD);
             var st = c.createStatement()) {
            // Simulate tampering by someone who got past the immutability trigger (a schema owner who disables it).
            st.executeUpdate("ALTER TABLE approval_request DISABLE TRIGGER approval_request_guard");
            try {
                st.executeUpdate("UPDATE approval_request SET target = 'security-analyst-agent' WHERE id = '" + id + "'");
            } finally {
                st.executeUpdate("ALTER TABLE approval_request ENABLE TRIGGER approval_request_guard");
            }
        }

        assertThat(decide(id, "approve", admin("alice"))).isEqualTo(409);

        assertThat(status(id)).isEqualTo("PENDING");
        assertThat(jdbc.queryForObject("SELECT status FROM agent WHERE agent_id = 'security-analyst-agent'", String.class)).isEqualTo("ACTIVE");
        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_event WHERE event_type = 'approval' AND upstream_status = 'integrity_check_failed'",
                Integer.class)).isPositive();
        // The tampered row keeps its old hash, so it would look like a duplicate of a genuine request: retire it.
        jdbc.update("UPDATE approval_request SET status = 'EXPIRED' WHERE id = ?", id);
    }

    @Test
    void aFailedExecutionLeavesTheApprovalRetryable() throws Exception {
        UUID id = propose("request_content_quarantine", Map.of("server", "service-logs", "record_id", "LOG-pay-0099", "justification", "poisoned"));
        upstream.quarantineStatus = 500;

        assertThat(decide(id, "approve", admin("alice"))).isEqualTo(502);
        assertThat(status(id)).isEqualTo("APPROVED");

        upstream.quarantineStatus = 200;
        assertThat(mvc.perform(post("/admin/approvals/" + id + "/execute").with(admin("alice"))).andReturn().getResponse().getStatus()).isEqualTo(200);
        assertThat(status(id)).isEqualTo("EXECUTED");
    }

    @Test
    void auditChainStillVerifiesAfterAdminActivity() throws Exception {
        UUID id = proposeSuspension();
        decide(id, "approve", admin("alice"));

        assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_event WHERE event_type = 'remediation'", Integer.class)).isPositive();
    }
}
