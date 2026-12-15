package dev.agentshield.gateway.upstream;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;
import dev.agentshield.gateway.GatewayProperties;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/**
 * Minimal MCP client for protected resources. The mock servers run stateless
 * Streamable HTTP with JSON responses, so one call is one POST (DESIGN.md D2).
 */
@Component
public class UpstreamClient {

    private final Map<String, String> urls;
    private final ObjectMapper json;
    private final RestClient http;
    private final AtomicLong ids = new AtomicLong();

    public UpstreamClient(GatewayProperties props, ObjectMapper json) {
        this.urls = props.upstreams();
        this.json = json;
        var factory = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build());
        factory.setReadTimeout(Duration.ofSeconds(30));
        this.http = RestClient.builder().requestFactory(factory).build();
    }

    public boolean knows(String upstream) {
        return urls.containsKey(upstream);
    }

    /** Sends a JSON-RPC request and returns the {@code result} node; throws if the upstream reports an error. */
    public JsonNode request(String upstream, String method, JsonNode params) {
        String base = urls.get(upstream);
        if (base == null) {
            throw new UpstreamException("no URL configured for upstream " + upstream, null);
        }
        ObjectNode rpc = json.createObjectNode().put("jsonrpc", "2.0").put("id", ids.incrementAndGet()).put("method", method);
        rpc.set("params", params);
        try {
            JsonNode reply = http.post().uri(base + "/mcp")
                    .contentType(MediaType.APPLICATION_JSON)
                    .accept(MediaType.APPLICATION_JSON, MediaType.TEXT_EVENT_STREAM)
                    .body(rpc).retrieve().body(JsonNode.class);
            if (reply == null || reply.has("error") || !reply.has("result")) {
                throw new UpstreamException("upstream " + upstream + " returned an error: "
                        + (reply == null ? "empty reply" : reply.path("error").path("message").asString("no result")), null);
            }
            return reply.get("result");
        } catch (UpstreamException e) {
            throw e;
        } catch (Exception e) {
            throw new UpstreamException("upstream " + upstream + " unreachable: " + e.getMessage(), e);
        }
    }

    /** Plain-HTTP POST to a data source's admin hook, used only by approved remediation. */
    public void adminPost(String upstream, String path, JsonNode body) {
        String base = urls.get(upstream);
        if (base == null) {
            throw new UpstreamException("no URL configured for upstream " + upstream, null);
        }
        try {
            http.post().uri(base + path).contentType(MediaType.APPLICATION_JSON).body(body).retrieve().toBodilessEntity();
        } catch (Exception e) {
            throw new UpstreamException("upstream " + upstream + " rejected " + path + ": " + e.getMessage(), e);
        }
    }

    public static class UpstreamException extends RuntimeException {
        public UpstreamException(String message, Throwable cause) {
            super(message, cause);
        }
    }
}
