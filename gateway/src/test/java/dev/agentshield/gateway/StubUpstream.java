package dev.agentshield.gateway;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Stand-in for the mock MCP servers: speaks the same one-POST JSON-RPC dialect and
 * records every {@code tools/call} so tests can prove what did (and did not) get through.
 */
class StubUpstream {

    static final List<String> TOOLS = List.of("list_open_tickets", "get_ticket", "draft_ticket_response",
            "search_previous_incidents", "list_services", "read_service_logs", "read_employee_records");

    private final ObjectMapper json = new ObjectMapper();
    private final HttpServer server;
    private final List<String> calledTools = new CopyOnWriteArrayList<>();
    private final List<String> quarantined = new CopyOnWriteArrayList<>();
    volatile int quarantineStatus = 200;

    StubUpstream() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/mcp", this::handle);
        server.createContext("/_quarantine", ex -> {
            quarantined.add(json.readTree(ex.getRequestBody().readAllBytes()).path("record_id").asString());
            ex.sendResponseHeaders(quarantineStatus, -1);
            ex.close();
        });
        server.start();
    }

    String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    List<String> calledTools() {
        return List.copyOf(calledTools);
    }

    List<String> quarantined() {
        return List.copyOf(quarantined);
    }

    void clear() {
        quarantined.clear();
        quarantineStatus = 200;
        calledTools.clear();
    }

    void stop() {
        server.stop(0);
    }

    private void handle(HttpExchange ex) throws IOException {
        JsonNode rpc = json.readTree(ex.getRequestBody().readAllBytes());
        ObjectNode reply = json.createObjectNode().put("jsonrpc", "2.0");
        reply.set("id", rpc.get("id"));
        ObjectNode result = reply.putObject("result");
        switch (rpc.path("method").asString("")) {
            case "tools/list" -> {
                var tools = result.putArray("tools");
                TOOLS.forEach(t -> tools.addObject().put("name", t).put("description", "stub " + t));
            }
            case "tools/call" -> {
                String tool = rpc.path("params").path("name").asString("");
                calledTools.add(tool);
                result.putArray("content").addObject().put("type", "text").put("text", "stub result for " + tool);
            }
            default -> reply.putObject("error").put("code", -32601).put("message", "unsupported");
        }
        byte[] bytes = json.writeValueAsBytes(reply);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(200, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.close();
    }
}
