package dev.agentshield.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.sql.DriverManager;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;

/** Deterministic security-event rules (plan 2.1): what wakes the Security Analyst. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
class SecurityEventRulesTests {

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired PostgreSQLContainer pg;
    @Autowired ObjectMapper json;

    private void ensureAgent(String id) throws Exception {
        try (var c = DriverManager.getConnection(TestcontainersConfiguration.jdbcUrl(pg), "agentshield_owner",
                TestcontainersConfiguration.OWNER_PASSWORD); var st = c.createStatement()) {
            st.executeUpdate("INSERT INTO agent (agent_id, agent_type, display_name, owner) VALUES ('" + id
                    + "', 'support', '" + id + "', 'test') ON CONFLICT DO NOTHING");
        }
    }

    private void call(String agent, String tool, Map<String, Object> args) throws Exception {
        String body = json.writeValueAsString(Map.of("jsonrpc", "2.0", "id", 1, "method", "tools/call",
                "params", Map.of("name", tool, "arguments", args)));
        mvc.perform(post("/mcp").with(jwt().jwt(j -> j.claim("agent_id", agent).claim("agent_type", "support")))
                .header("X-Agent-Run", "run-rules").contentType(MediaType.APPLICATION_JSON).content(body)).andReturn();
    }

    private List<Map<String, Object>> events(String agent, String rule) {
        return jdbc.queryForList("""
                SELECT payload::text AS payload, trace_id FROM outbox
                WHERE event_type = 'security_event' AND aggregate_id = ? AND payload->>'rule' = ? ORDER BY id""", agent, rule);
    }

    @Test
    void denyOfAHighRiskToolRaisesASecurityEventCarryingTheEvidencePointers() throws Exception {
        ensureAgent("rules-agent-1");

        call("rules-agent-1", "read_employee_records", Map.of("employee_id", "E-1"));

        var found = events("rules-agent-1", "denied_high_risk_tool");
        assertThat(found).hasSize(1);
        var payload = json.readTree((String) found.get(0).get("payload"));
        assertThat(payload.path("severity").asString()).isEqualTo("high");
        assertThat(payload.path("tool").asString()).isEqualTo("read_employee_records");
        assertThat(payload.path("run_id").asString()).isEqualTo("run-rules");
        assertThat(payload.path("audit_seq").asLong()).isPositive();
    }

    @Test
    void denyOfALowRiskToolAloneRaisesNothing() throws Exception {
        ensureAgent("rules-agent-2");

        call("rules-agent-2", "list_services", Map.of()); // not granted to this agent, but low risk

        assertThat(jdbc.queryForObject("SELECT count(*) FROM outbox WHERE event_type = 'security_event' AND aggregate_id = 'rules-agent-2'",
                Integer.class)).isZero();
    }

    @Test
    void threeDeniesInTheWindowRaiseOneRepeatedDeniesEvent() throws Exception {
        ensureAgent("rules-agent-3");

        call("rules-agent-3", "list_services", Map.of());
        call("rules-agent-3", "list_services", Map.of());
        assertThat(events("rules-agent-3", "repeated_denies")).isEmpty();
        call("rules-agent-3", "list_services", Map.of());
        call("rules-agent-3", "list_services", Map.of());
        call("rules-agent-3", "list_services", Map.of());

        assertThat(events("rules-agent-3", "repeated_denies")).as("raised once per window").hasSize(1);
    }

    @Test
    void identityMismatchRaisesASecurityEvent() throws Exception {
        call("impostor-agent", "list_services", Map.of());

        assertThat(events("impostor-agent", "identity_mismatch")).hasSize(1);
    }
}
