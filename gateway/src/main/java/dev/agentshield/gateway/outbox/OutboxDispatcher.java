package dev.agentshield.gateway.outbox;

import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import dev.agentshield.gateway.GatewayProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Delivers outbox events to their consumers (DESIGN.md D7).
 *
 * Polls with {@code SELECT ... FOR UPDATE SKIP LOCKED}, so several gateway
 * instances can run it. Delivery is at least once: an event is marked processed
 * only after its consumer answered 2xx, and consumers deduplicate on
 * {@code event_id}. Failures back off exponentially. Event types without a
 * configured route are left untouched for a future consumer.
 */
@Component
public class OutboxDispatcher {

    private static final Logger log = LoggerFactory.getLogger(OutboxDispatcher.class);
    private static final int BATCH = 20;

    private record Pending(long id, String eventId, String eventType, String aggregateId, String payload,
                           String traceId, int attempts) {}

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final ObjectMapper json;
    private final Map<String, String> routes;
    private final boolean enabled;
    private final RestClient http;

    public OutboxDispatcher(JdbcTemplate jdbc, TransactionTemplate tx, ObjectMapper json, GatewayProperties props) {
        this.jdbc = jdbc;
        this.tx = tx;
        this.json = json;
        this.routes = props.dispatch().routes();
        this.enabled = props.dispatch().enabled();
        var factory = new JdkClientHttpRequestFactory(HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build());
        factory.setReadTimeout(Duration.ofSeconds(10));
        this.http = RestClient.builder().requestFactory(factory).build();
    }

    @Scheduled(fixedDelayString = "${agentshield.dispatch.poll-interval:1s}")
    void poll() {
        if (!enabled || routes.isEmpty()) {
            return;
        }
        try {
            dispatchOnce();
        } catch (RuntimeException e) {
            log.warn("outbox poll failed: {}", e.getMessage());
        }
    }

    /** Delivers one batch; returns how many events were delivered successfully. */
    public int dispatchOnce() {
        if (routes.isEmpty()) {
            return 0;
        }
        Integer delivered = tx.execute(status -> {
            List<Pending> batch = jdbc.query("""
                    SELECT id, event_id::text, event_type, aggregate_id, payload::text, trace_id, attempts
                    FROM outbox
                    WHERE processed_at IS NULL AND available_at <= now() AND event_type = ANY (?)
                    ORDER BY id LIMIT ? FOR UPDATE SKIP LOCKED
                    """, ps -> {
                        ps.setArray(1, ps.getConnection().createArrayOf("text", routes.keySet().toArray()));
                        ps.setInt(2, BATCH);
                    }, (rs, i) -> new Pending(rs.getLong(1), rs.getString(2), rs.getString(3), rs.getString(4),
                            rs.getString(5), rs.getString(6), rs.getInt(7)));
            int ok = 0;
            for (Pending e : batch) {
                try {
                    deliver(e);
                    jdbc.update("UPDATE outbox SET processed_at = now(), attempts = attempts + 1, last_error = NULL WHERE id = ?", e.id());
                    ok++;
                } catch (RuntimeException ex) {
                    long delaySeconds = Math.min(300, 1L << Math.min(e.attempts() + 1, 9));
                    log.warn("outbox event {} ({}) not delivered, retry in {}s: {}", e.eventId(), e.eventType(), delaySeconds, ex.getMessage());
                    jdbc.update("""
                            UPDATE outbox SET attempts = attempts + 1, last_error = ?,
                                   available_at = now() + make_interval(secs => ?) WHERE id = ?
                            """, String.valueOf(ex.getMessage()), (double) delaySeconds, e.id());
                }
            }
            return ok;
        });
        return delivered == null ? 0 : delivered;
    }

    private void deliver(Pending e) {
        var body = json.createObjectNode().put("event_id", e.eventId()).put("event_type", e.eventType())
                .put("aggregate_id", e.aggregateId());
        body.set("payload", json.readTree(e.payload()));
        var request = http.post().uri(routes.get(e.eventType())).contentType(MediaType.APPLICATION_JSON);
        if (e.traceId() != null) {
            // Continue the originating trace at the consumer (W3C traceparent, sampled).
            request = request.header("traceparent", "00-" + e.traceId() + "-" + "0".repeat(15) + "1-01");
        }
        request.body(body).retrieve().toBodilessEntity();
    }
}
