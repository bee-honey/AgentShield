package dev.agentshield.gateway.audit;

import java.util.regex.Pattern;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/** Masks values of credential-looking argument names before they are stored in the audit log. */
final class Redactor {

    private static final Pattern SENSITIVE = Pattern.compile("(?i)pass(word|wd)?|secret|token|api[_-]?key|credential|authorization");

    private Redactor() {}

    static JsonNode redact(JsonNode node, ObjectMapper json) {
        if (node.isObject()) {
            ObjectNode out = json.createObjectNode();
            for (String name : node.propertyNames()) {
                out.set(name, SENSITIVE.matcher(name).find() ? json.getNodeFactory().textNode("[REDACTED]")
                        : redact(node.get(name), json));
            }
            return out;
        }
        if (node.isArray()) {
            var out = json.createArrayNode();
            node.forEach(child -> out.add(redact(child, json)));
            return out;
        }
        return node;
    }
}
