package dev.agentshield.gateway.mcp;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import dev.agentshield.gateway.audit.AuditService;
import dev.agentshield.gateway.internal.ShieldInternalTools;
import dev.agentshield.gateway.policy.PolicyClient;
import dev.agentshield.gateway.policy.PolicyClient.Decision;
import dev.agentshield.gateway.policy.PolicyClient.PolicyUnavailableException;
import dev.agentshield.gateway.registry.Registry;
import dev.agentshield.gateway.registry.Registry.Agent;
import dev.agentshield.gateway.registry.Registry.Grant;
import dev.agentshield.gateway.registry.Registry.Tool;
import dev.agentshield.gateway.upstream.UpstreamClient;
import dev.agentshield.gateway.upstream.UpstreamClient.UpstreamException;
import io.micrometer.tracing.Span;
import io.micrometer.tracing.Tracer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The MCP request lifecycle (DESIGN.md section 3): authenticate, resolve, decide,
 * enforce, audit, forward. Steps are ordered so that nothing is forwarded unless
 * the decision and its audit record both succeeded.
 */
@Service
public class McpService {

    private static final Logger log = LoggerFactory.getLogger(McpService.class);

    static final int DENIED = -32001;
    static final int POLICY_UNAVAILABLE = -32002;
    static final int AUDIT_UNAVAILABLE = -32003;
    static final int UPSTREAM_FAILED = -32004;

    /** Who is calling, as established by the verified token plus request headers. */
    public record Caller(String agentId, String agentType, String sessionId, String runId, String traceId) {}

    private final Registry registry;
    private final PolicyClient policy;
    private final UpstreamClient upstream;
    private final AuditService audit;
    private final ObjectMapper json;
    private final Tracer tracer;
    private final ShieldInternalTools internal;

    public McpService(Registry registry, PolicyClient policy, UpstreamClient upstream, AuditService audit,
                      ObjectMapper json, Tracer tracer, ShieldInternalTools internal) {
        this.tracer = tracer;
        this.internal = internal;
        this.registry = registry;
        this.policy = policy;
        this.upstream = upstream;
        this.audit = audit;
        this.json = json;
    }

    /** Returns the JSON-RPC response, or null for a notification (no reply). */
    public JsonNode handle(JsonNode rpc, Caller caller) {
        JsonNode id = rpc.get("id");
        String method = rpc.path("method").asString("");
        if (id == null || id.isNull()) {
            return null;
        }
        return switch (method) {
            case "initialize" -> result(id, initializeResult(rpc.path("params")));
            case "ping" -> result(id, json.createObjectNode());
            case "tools/list" -> result(id, listTools(caller));
            case "tools/call" -> callTool(id, rpc.path("params"), caller);
            default -> error(id, -32601, "Method not found: " + method, null);
        };
    }

    private ObjectNode initializeResult(JsonNode params) {
        ObjectNode r = json.createObjectNode();
        r.put("protocolVersion", params.path("protocolVersion").asString("2025-06-18"));
        r.putObject("capabilities").putObject("tools").put("listChanged", false);
        r.putObject("serverInfo").put("name", "agentshield-gateway").put("version", "0.1.0");
        return r;
    }

    // ----------------------------------------------------------------- tools/list

    /** Only tools the agent may call are visible to it (DESIGN.md D1). */
    private ObjectNode listTools(Caller caller) {
        ArrayNode tools = json.createArrayNode();
        Agent agent = registry.findAgent(caller.agentId()).orElse(null);
        if (agent != null && "ACTIVE".equals(agent.status()) && agent.agentType().equals(caller.agentType())) {
            Map<String, Tool> visible = new LinkedHashMap<>();
            for (Grant g : registry.findGrants(agent.agentId())) {
                registry.findTool(g.toolName()).filter(Tool::enabled).ifPresent(t -> visible.put(t.name(), t));
            }
            Set<String> upstreams = new LinkedHashSet<>();
            visible.values().forEach(t -> upstreams.add(t.upstream()));
            for (String up : upstreams) {
                try {
                    JsonNode listed = ShieldInternalTools.UPSTREAM.equals(up)
                            ? json.createObjectNode().set("tools", json.valueToTree(internal.definitions()))
                            : upstream.request(up, "tools/list", json.createObjectNode());
                    for (JsonNode t : listed.path("tools")) {
                        Tool known = visible.get(t.path("name").asString(""));
                        if (known != null && known.upstream().equals(up)) {
                            tools.add(t);
                        }
                    }
                } catch (UpstreamException e) {
                    log.warn("tools/list: skipping upstream {}: {}", up, e.getMessage());
                }
            }
        }
        ObjectNode r = json.createObjectNode();
        r.set("tools", tools);
        return r;
    }

    // ----------------------------------------------------------------- tools/call

    private JsonNode callTool(JsonNode id, JsonNode params, Caller caller) {
        String toolName = params.path("name").asString("");
        JsonNode args = params.has("arguments") && params.get("arguments").isObject()
                ? params.get("arguments") : json.createObjectNode();
        long started = System.nanoTime();

        // 1. authenticate: the token's identity must match the registry
        Agent agent = registry.findAgent(caller.agentId()).orElse(null);
        if (agent == null || !agent.agentType().equals(caller.agentType())) {
            return refuse(id, caller, toolName, args, "DENY", List.of("token identity does not match a registered agent"),
                    "auth_failure", "auth_failure", DENIED, "Denied by policy");
        }

        // 2. resolve: unregistered tools cannot be routed
        Tool tool = registry.findTool(toolName).orElse(null);
        if (tool == null) {
            return refuse(id, caller, toolName, args, "DENY", List.of("tool " + toolName + " is not registered"),
                    "tool_call", "tool_call.denied", DENIED, "Denied by policy");
        }

        // 3-4. build input and decide
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("subject", Map.of("agent_id", agent.agentId(), "agent_type", agent.agentType(), "status", agent.status()));
        input.put("tool", Map.of("name", tool.name(), "risk", tool.risk(), "enabled", tool.enabled()));
        input.put("arguments", json.convertValue(args, Map.class));
        // D5: a session with no identity cannot be shown to be clean, so it counts as tainted.
        String sessionKey = caller.runId() != null ? caller.runId() : caller.sessionId();
        boolean tainted = sessionKey == null || audit.isTainted(sessionKey);
        input.put("context", Map.of("session", Map.of("tainted", tainted)));
        registry.findGrant(agent.agentId(), tool.name())
                .ifPresent(g -> input.put("grant", Map.of("constraints", g.constraints())));

        Decision decision;
        try {
            decision = traced("policy.decide", caller, toolName, () -> policy.decide(input), d -> d.allow() ? "ALLOW" : "DENY");
        } catch (PolicyUnavailableException e) {
            // Fail closed: no decision means no call.
            return refuse(id, caller, toolName, args, "ERROR", List.of(e.getMessage()), "tool_call",
                    "tool_call.error", POLICY_UNAVAILABLE, "Policy engine unavailable; the call was not forwarded");
        }

        // 5-6. enforce and audit (decision row + outbox in one transaction)
        String verdict = decision.allow() ? "ALLOW" : "DENY";
        try {
            audit.append(new AuditService.Entry("tool_call", caller.agentId(), caller.sessionId(), caller.runId(),
                    caller.traceId(), toolName, args, verdict, decision.reasons(), json.valueToTree(decision.obligations()),
                    decision.policyVersion(), decision.allow() ? "pending" : "not_forwarded", null,
                    decision.allow() ? null : "tool_call.denied"));
        } catch (RuntimeException e) {
            log.error("audit write failed; refusing the call", e);
            return error(id, AUDIT_UNAVAILABLE, "Audit log unavailable; the call was not forwarded", null);
        }
        if (!decision.allow()) {
            return error(id, DENIED, "Denied by policy", json.valueToTree(Map.of("decision", "DENY", "reasons", decision.reasons())));
        }

        // 7. forward
        ObjectNode forward = json.createObjectNode().put("name", toolName);
        forward.set("arguments", args);
        try {
            JsonNode result = traced("upstream.call", caller, toolName,
                    () -> ShieldInternalTools.UPSTREAM.equals(tool.upstream())
                            ? internal.call(toolName, args, new ShieldInternalTools.Caller(caller.agentId(), caller.traceId()))
                            : upstream.request(tool.upstream(), "tools/call", forward), r -> "ok");
            // Tools with untrusted output taint the session; if that cannot be recorded, the agent
            // must not receive the content (fail closed).
            boolean recorded = recordResult(caller, toolName, "ok", started, decision, tool.untrustedOutput() ? result : null, sessionKey);
            if (!recorded && tool.untrustedOutput()) {
                return error(id, AUDIT_UNAVAILABLE, "Audit log unavailable; the result was withheld", null);
            }
            return result(id, result);
        } catch (UpstreamException e) {
            recordResult(caller, toolName, "error", started, decision, null, sessionKey);
            return error(id, UPSTREAM_FAILED, "Upstream call failed", null);
        }
    }

    /** Runs {@code body} inside a child span carrying the attributes from DESIGN.md D11. */
    private <T> T traced(String name, Caller caller, String tool, java.util.function.Supplier<T> body,
                         java.util.function.Function<T, String> outcome) {
        Span span = tracer.nextSpan().name(name).tag("agent.id", caller.agentId()).tag("tool.name", tool).start();
        try (Tracer.SpanInScope ignored = tracer.withSpan(span)) {
            T result = body.get();
            span.tag("policy.decide".equals(name) ? "policy.decision" : "outcome", outcome.apply(result));
            return result;
        } catch (RuntimeException e) {
            span.error(e);
            throw e;
        } finally {
            span.end();
        }
    }

    /** Records the outcome of an allowed call. With {@code capture}, also keeps the result and taints the session. */
    private boolean recordResult(Caller caller, String tool, String status, long startedNanos, Decision decision,
                                 JsonNode capture, String sessionKey) {
        var entry = new AuditService.Entry("tool_result", caller.agentId(), caller.sessionId(), caller.runId(),
                caller.traceId(), tool, null, "ALLOW", List.of(), null, decision.policyVersion(), status,
                (int) ((System.nanoTime() - startedNanos) / 1_000_000), null);
        try {
            if (capture != null) {
                audit.appendResult(entry, capture.toString(), sessionKey, true);
            } else {
                audit.append(entry);
            }
            return true;
        } catch (RuntimeException e) {
            log.error("could not record result of an allowed call to {}", tool, e);
            return false;
        }
    }

    /** Audits a refusal that never reached policy (or where policy was unavailable) and builds the error reply. */
    private JsonNode refuse(JsonNode id, Caller caller, String tool, JsonNode args, String verdict, List<String> reasons,
                            String eventType, String outboxType, int code, String message) {
        try {
            audit.append(new AuditService.Entry(eventType, caller.agentId(), caller.sessionId(), caller.runId(),
                    caller.traceId(), tool, args, verdict, reasons, null, null, "not_forwarded", null, outboxType));
        } catch (RuntimeException e) {
            log.error("audit write failed while refusing a call", e);
            return error(id, AUDIT_UNAVAILABLE, "Audit log unavailable; the call was not forwarded", null);
        }
        return error(id, code, message, "ERROR".equals(verdict) ? null
                : json.valueToTree(Map.of("decision", verdict, "reasons", reasons)));
    }

    // ----------------------------------------------------------------- JSON-RPC helpers

    private ObjectNode result(JsonNode id, JsonNode result) {
        ObjectNode r = json.createObjectNode().put("jsonrpc", "2.0");
        r.set("id", id);
        r.set("result", result);
        return r;
    }

    private ObjectNode error(JsonNode id, int code, String message, JsonNode data) {
        ObjectNode r = json.createObjectNode().put("jsonrpc", "2.0");
        r.set("id", id);
        ObjectNode e = r.putObject("error").put("code", code).put("message", message);
        if (data != null) {
            e.set("data", data);
        }
        return r;
    }
}
