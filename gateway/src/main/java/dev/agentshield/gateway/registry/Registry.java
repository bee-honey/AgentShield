package dev.agentshield.gateway.registry;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/** Read access to the agent, tool and grant tables (the source of truth, DESIGN.md D4). */
@Repository
public class Registry {

    public record Agent(String agentId, String agentType, String status) {}

    public record Tool(String name, String upstream, String risk, boolean enabled, boolean untrustedOutput) {}

    /** An unexpired grant; {@code constraints} maps an argument name to its permitted values. */
    public record Grant(String toolName, Map<String, List<Object>> constraints) {}

    private static final TypeReference<Map<String, List<Object>>> CONSTRAINTS = new TypeReference<>() {};

    private final JdbcTemplate jdbc;
    private final ObjectMapper json;

    public Registry(JdbcTemplate jdbc, ObjectMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    public Optional<Agent> findAgent(String agentId) {
        return jdbc.query("SELECT agent_id, agent_type, status FROM agent WHERE agent_id = ?",
                (rs, i) -> new Agent(rs.getString(1), rs.getString(2), rs.getString(3)), agentId)
                .stream().findFirst();
    }

    public Optional<Tool> findTool(String name) {
        return jdbc.query("SELECT tool_name, upstream, risk, enabled, untrusted_output FROM tool WHERE tool_name = ?",
                (rs, i) -> new Tool(rs.getString(1), rs.getString(2), rs.getString(3), rs.getBoolean(4), rs.getBoolean(5)),
                name).stream().findFirst();
    }

    public Optional<Grant> findGrant(String agentId, String toolName) {
        return jdbc.query("""
                SELECT tool_name, constraints::text FROM agent_grant
                WHERE agent_id = ? AND tool_name = ? AND (expires_at IS NULL OR expires_at > now())
                """, (rs, i) -> toGrant(rs.getString(1), rs.getString(2)), agentId, toolName)
                .stream().findFirst();
    }

    public List<Grant> findGrants(String agentId) {
        return jdbc.query("""
                SELECT tool_name, constraints::text FROM agent_grant
                WHERE agent_id = ? AND (expires_at IS NULL OR expires_at > now())
                """, (rs, i) -> toGrant(rs.getString(1), rs.getString(2)), agentId);
    }

    private Grant toGrant(String tool, String constraintsJson) {
        try {
            return new Grant(tool, json.readValue(constraintsJson, CONSTRAINTS));
        } catch (Exception e) {
            // A grant we cannot parse must never widen access: surface it, don't guess.
            throw new IllegalStateException("unreadable constraints on grant for tool " + tool, e);
        }
    }
}
