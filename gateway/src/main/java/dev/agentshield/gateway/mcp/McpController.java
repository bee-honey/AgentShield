package dev.agentshield.gateway.mcp;

import tools.jackson.databind.JsonNode;
import dev.agentshield.gateway.mcp.McpService.Caller;
import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/** MCP Streamable HTTP endpoint (JSON responses only; no server-initiated streams). */
@RestController
public class McpController {

    private final McpService mcp;

    private final Tracer tracer;

    public McpController(McpService mcp, Tracer tracer) {
        this.mcp = mcp;
        this.tracer = tracer;
    }

    @PostMapping(value = "/mcp", consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<JsonNode> post(
            @RequestBody JsonNode body,
            @AuthenticationPrincipal Jwt jwt,
            @RequestHeader(value = "X-Agent-Session", required = false) String sessionId,
            @RequestHeader(value = "X-Agent-Run", required = false) String runId) {
        if (!body.isObject()) {
            return ResponseEntity.badRequest().build();
        }
        String agentId = jwt.getClaimAsString("agent_id");
        String agentType = jwt.getClaimAsString("agent_type");
        if (agentId == null || agentType == null) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }
        JsonNode reply = mcp.handle(body, new Caller(agentId, agentType, sessionId, runId, currentTraceId()));
        return reply == null ? ResponseEntity.accepted().build() : ResponseEntity.ok(reply);
    }

    /** Streamable HTTP allows a GET stream; this gateway does not offer one. */
    @GetMapping("/mcp")
    public ResponseEntity<Void> get() {
        return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED).header("Allow", "POST").build();
    }

    /** The trace id of the server span for this request (continues the caller's traceparent if sent). */
    private String currentTraceId() {
        Span span = tracer.currentSpan();
        return span == null ? null : span.context().traceId();
    }
}
