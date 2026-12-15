package dev.agentshield.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.time.Duration;
import java.util.Map;

import dev.agentshield.gateway.audit.AuditService;
import dev.agentshield.gateway.policy.PolicyClient;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/** The gateway must refuse, and forward nothing, when a dependency of the decision path is down. */
class FailClosedTests {

    private static JsonNode call(MockMvc mvc, ObjectMapper json, String tool, Map<String, Object> args) throws Exception {
        String body = json.writeValueAsString(Map.of("jsonrpc", "2.0", "id", 1, "method", "tools/call",
                "params", Map.of("name", tool, "arguments", args)));
        return json.readTree(mvc.perform(post("/mcp")
                        .with(jwt().jwt(j -> j.claim("agent_id", "support-agent").claim("agent_type", "support")))
                        .contentType(MediaType.APPLICATION_JSON).content(body))
                .andReturn().getResponse().getContentAsString());
    }

    /** OPA is unreachable (nothing listens on port 1). */
    @Nested
    @Import({TestcontainersConfiguration.class, PolicyDown.DeadOpa.class})
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("dev")
    class PolicyDown {

        @TestConfiguration(proxyBeanMethods = false)
        static class DeadOpa {
            @Bean
            @Primary
            PolicyClient deadPolicyClient() {
                return new PolicyClient(new GatewayProperties(
                        new GatewayProperties.Opa("http://127.0.0.1:1", Duration.ofMillis(500)), Map.of(), null));
            }
        }

        @Autowired MockMvc mvc;
        @Autowired ObjectMapper json;
        @Autowired StubUpstream upstream;

        @BeforeEach
        void reset() {
            upstream.clear();
        }

        @Test
        void callIsRefusedAndNotForwardedWhenOpaIsDown() throws Exception {
            JsonNode reply = call(mvc, json, "list_services", Map.of());

            assertThat(reply.at("/error/code").asInt()).isEqualTo(-32002);
            assertThat(upstream.calledTools()).isEmpty();
        }
    }

    /** The audit store rejects writes. */
    @Nested
    @Import(TestcontainersConfiguration.class)
    @SpringBootTest
    @AutoConfigureMockMvc
    @ActiveProfiles("dev")
    class AuditDown {

        @Autowired MockMvc mvc;
        @Autowired ObjectMapper json;
        @Autowired StubUpstream upstream;
        @MockitoBean AuditService audit;

        @Test
        void allowedCallIsNotForwardedWhenAuditCannotBeWritten() throws Exception {
            when(audit.append(any())).thenThrow(new IllegalStateException("database down"));
            upstream.clear();

            JsonNode reply = call(mvc, json, "list_services", Map.of());

            assertThat(reply.at("/error/code").asInt()).isEqualTo(-32003);
            assertThat(upstream.calledTools()).isEmpty();
        }
    }
}
