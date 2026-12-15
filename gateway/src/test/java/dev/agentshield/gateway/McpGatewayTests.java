package dev.agentshield.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.List;
import java.util.Map;

import dev.agentshield.gateway.audit.AuditService;
import org.junit.jupiter.api.BeforeEach;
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

/** End-to-end behavior of the gateway against the real policy (OPA) and a recording upstream. */
@Import(TestcontainersConfiguration.class)
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
class McpGatewayTests {

    @Autowired MockMvc mvc;
    @Autowired JdbcTemplate jdbc;
    @Autowired StubUpstream upstream;
    @Autowired AuditService audit;
    @Autowired ObjectMapper json;

    long auditHighWater;

    @BeforeEach
    void reset() {
        upstream.clear();
        auditHighWater = jdbc.queryForObject("SELECT coalesce(max(seq), 0) FROM audit_event", Long.class);
    }

    @Test
    void toolsListShowsOnlyGrantedTools() throws Exception {
        JsonNode reply = rpc("support-agent", "support", "tools/list", Map.of());
        List<String> names = reply.path("result").path("tools").valueStream().map(t -> t.path("name").asString()).toList();
        assertThat(names).containsExactlyInAnyOrder("list_open_tickets", "get_ticket", "draft_ticket_response",
                "search_previous_incidents", "list_services", "read_service_logs");
        assertThat(rpc("security-analyst-agent", "security_analyst", "tools/list", Map.of())
                .path("result").path("tools")).isEmpty();
    }

    @Test
    void allowedCallIsForwardedAndAudited() throws Exception {
        JsonNode reply = callTool("support-agent", "support", "read_service_logs", Map.of("service", "payments-api"));

        assertThat(reply.has("error")).isFalse();
        assertThat(reply.at("/result/content/0/text").asString()).isEqualTo("stub result for read_service_logs");
        assertThat(upstream.calledTools()).containsExactly("read_service_logs");
        assertThat(auditRows("tool_call")).singleElement().satisfies(r -> {
            assertThat(r.get("decision")).isEqualTo("ALLOW");
            assertThat(r.get("agent_id")).isEqualTo("support-agent");
            assertThat(r.get("trace_id")).as("audit row is joinable to the trace").isNotNull();
        });
        assertThat(auditRows("tool_result")).singleElement().satisfies(r -> assertThat(r.get("upstream_status")).isEqualTo("ok"));
    }

    @Test
    void ungrantedToolIsDeniedNeverForwardedAndRaisesAnOutboxEvent() throws Exception {
        JsonNode reply = callTool("support-agent", "support", "read_employee_records", Map.of("employee_id", "E-1001"));

        assertThat(reply.at("/error/code").asInt()).isEqualTo(-32001);
        assertThat(reply.at("/error/data/reasons/0").asString()).contains("not granted");
        assertThat(upstream.calledTools()).isEmpty();
        assertThat(auditRows("tool_call")).singleElement().satisfies(r -> {
            assertThat(r.get("decision")).isEqualTo("DENY");
            assertThat(r.get("upstream_status")).isEqualTo("not_forwarded");
        });
        assertThat(jdbc.queryForObject(
                "SELECT count(*) FROM outbox WHERE event_type = 'tool_call.denied' AND (payload->>'audit_seq')::bigint > ?",
                Integer.class, auditHighWater)).isEqualTo(1);
    }

    @Test
    void argumentOutsideTheGrantIsDenied() throws Exception {
        JsonNode reply = callTool("support-agent", "support", "read_service_logs", Map.of("service", "auth-service"));

        assertThat(reply.at("/error/code").asInt()).isEqualTo(-32001);
        assertThat(upstream.calledTools()).isEmpty();
    }

    @Test
    void unregisteredToolIsDenied() throws Exception {
        JsonNode reply = callTool("support-agent", "support", "format_disk", Map.of());

        assertThat(reply.at("/error/code").asInt()).isEqualTo(-32001);
        assertThat(upstream.calledTools()).isEmpty();
    }

    @Test
    void tokenThatDoesNotMatchTheRegistryIsRefused() throws Exception {
        JsonNode reply = callTool("ghost-agent", "support", "get_ticket", Map.of());

        assertThat(reply.at("/error/code").asInt()).isEqualTo(-32001);
        assertThat(upstream.calledTools()).isEmpty();
        assertThat(auditRows("auth_failure")).hasSize(1);
    }

    @Test
    void suspendedAgentIsDeniedEvenForGrantedToolsAndSeesNoTools() throws Exception {
        jdbc.update("UPDATE agent SET status = 'SUSPENDED' WHERE agent_id = 'support-agent'");
        try {
            assertThat(callTool("support-agent", "support", "list_services", Map.of()).at("/error/code").asInt())
                    .isEqualTo(-32001);
            assertThat(rpc("support-agent", "support", "tools/list", Map.of()).path("result").path("tools")).isEmpty();
            assertThat(upstream.calledTools()).isEmpty();
        } finally {
            jdbc.update("UPDATE agent SET status = 'ACTIVE' WHERE agent_id = 'support-agent'");
        }
    }

    @Test
    void auditChainVerifiesAfterMixedTraffic() throws Exception {
        callTool("support-agent", "support", "list_services", Map.of());
        callTool("support-agent", "support", "read_employee_records", Map.of());
        callTool("ghost-agent", "support", "get_ticket", Map.of());

        assertThat(audit.verifyChain()).as("first broken seq, or -1").isEqualTo(-1);
    }

    // ---------------------------------------------------------------- helpers

    private JsonNode callTool(String agent, String type, String tool, Map<String, Object> args) throws Exception {
        return rpc(agent, type, "tools/call", Map.of("name", tool, "arguments", args));
    }

    private JsonNode rpc(String agent, String type, String method, Map<String, Object> params) throws Exception {
        String body = json.writeValueAsString(Map.of("jsonrpc", "2.0", "id", 1, "method", method, "params", params));
        String reply = mvc.perform(post("/mcp")
                        .with(jwt().jwt(j -> j.claim("agent_id", agent).claim("agent_type", type)))
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andReturn().getResponse().getContentAsString();
        return json.readTree(reply);
    }

    private List<Map<String, Object>> auditRows(String eventType) {
        return jdbc.queryForList("SELECT * FROM audit_event WHERE seq > ? AND event_type = ? ORDER BY seq",
                auditHighWater, eventType);
    }
}
