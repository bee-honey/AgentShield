package dev.agentshield.gateway.policy;

import java.net.http.HttpClient;
import java.util.List;
import java.util.Map;

import dev.agentshield.gateway.GatewayProperties;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/**
 * Asks OPA for a tool-call decision. Fails closed: any problem reaching OPA or
 * reading its answer is reported as {@link PolicyUnavailableException}, which
 * the caller must treat as a denial (DESIGN.md section 1).
 */
@Component
public class PolicyClient {

    public record Decision(boolean allow, List<String> reasons, List<Object> obligations, String risk, String policyVersion) {}

    public static class PolicyUnavailableException extends RuntimeException {
        public PolicyUnavailableException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private static final String DECISION_PATH = "/v1/data/agentshield/authz/decision";

    private final RestClient http;

    public PolicyClient(GatewayProperties props) {
        var factory = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(props.opa().timeout()).build());
        factory.setReadTimeout(props.opa().timeout());
        this.http = RestClient.builder().baseUrl(props.opa().url()).requestFactory(factory).build();
    }

    @SuppressWarnings("unchecked")
    public Decision decide(Map<String, Object> input) {
        try {
            Map<String, Object> body = http.post().uri(DECISION_PATH)
                    .body(Map.of("input", input))
                    .retrieve().body(Map.class);
            Object result = body == null ? null : body.get("result");
            if (!(result instanceof Map<?, ?> r) || !(r.get("allow") instanceof Boolean allow)) {
                throw new IllegalStateException("OPA returned no usable decision");
            }
            return new Decision(allow,
                    r.get("reasons") instanceof List<?> l ? l.stream().map(String::valueOf).toList() : List.of(),
                    r.get("obligations") instanceof List<?> o ? (List<Object>) o : List.of(),
                    String.valueOf(r.get("risk")),
                    String.valueOf(r.get("policy_version")));
        } catch (Exception e) {
            throw new PolicyUnavailableException("policy engine unavailable: " + e.getMessage(), e);
        }
    }
}
