package dev.agentshield.gateway.approval;

import dev.agentshield.gateway.audit.CanonicalJson;
import tools.jackson.databind.JsonNode;

/**
 * An approval authorizes exactly one action: {@code action_hash = sha256(action | target | parameters_hash)}
 * (DESIGN.md D8). The executor recomputes it from the stored fields before acting.
 */
public final class ApprovalHashes {

    private ApprovalHashes() {}

    public static String parametersHash(JsonNode parameters) {
        return CanonicalJson.sha256(CanonicalJson.of(parameters));
    }

    public static String actionHash(String action, String target, String parametersHash) {
        return CanonicalJson.sha256(action + "\u001f" + target + "\u001f" + parametersHash);
    }
}
