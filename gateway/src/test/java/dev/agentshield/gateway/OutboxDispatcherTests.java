package dev.agentshield.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpServer;
import dev.agentshield.gateway.outbox.OutboxDispatcher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistrar;
import org.springframework.test.context.TestPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Import({TestcontainersConfiguration.class, OutboxDispatcherTests.Consumer.class})
@SpringBootTest
@ActiveProfiles("dev")
@TestPropertySource(properties = "agentshield.dispatch.enabled=false") // tests drive dispatchOnce() themselves
class OutboxDispatcherTests {

    /** A fake consumer (the agent runner) that records deliveries and can be told to fail. */
    static class ConsumerServer {
        final List<JsonNode> bodies = new CopyOnWriteArrayList<>();
        final List<String> traceparents = new CopyOnWriteArrayList<>();
        final AtomicInteger status = new AtomicInteger(202);
        final HttpServer server;

        ConsumerServer(ObjectMapper json) throws IOException {
            server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/events", ex -> {
                bodies.add(json.readTree(ex.getRequestBody().readAllBytes()));
                traceparents.add(ex.getRequestHeaders().getFirst("traceparent"));
                ex.sendResponseHeaders(status.get(), -1);
                ex.close();
            });
            server.start();
        }

        String url() {
            return "http://127.0.0.1:" + server.getAddress().getPort() + "/events";
        }
    }

    @TestConfiguration(proxyBeanMethods = false)
    static class Consumer {
        @Bean(destroyMethod = "")
        ConsumerServer consumerServer() throws IOException {
            return new ConsumerServer(new ObjectMapper());
        }

        @Bean
        DynamicPropertyRegistrar route(ConsumerServer c) {
            return r -> r.add("agentshield.dispatch.routes[ticket.created]", c::url);
        }
    }

    @Autowired JdbcTemplate jdbc;
    @Autowired OutboxDispatcher dispatcher;
    @Autowired ConsumerServer consumer;

    @BeforeEach
    void reset() {
        consumer.bodies.clear();
        consumer.traceparents.clear();
        consumer.status.set(202);
        // Park anything left over from other tests so this test sees only its own events.
        jdbc.update("UPDATE outbox SET processed_at = now() WHERE processed_at IS NULL");
    }

    private UUID insert(String type, String traceId) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO outbox (event_id, event_type, aggregate_type, aggregate_id, payload, trace_id)
                VALUES (?, ?, 'ticket', 'T-1', '{"ticket_id":"T-1"}'::jsonb, ?)
                """, id, type, traceId);
        return id;
    }

    @Test
    void deliversARoutedEventOnceAndMarksItProcessed() {
        UUID id = insert("ticket.created", "4bf92f3577b34da6a3ce929d0e0e4736");

        assertThat(dispatcher.dispatchOnce()).isEqualTo(1);
        assertThat(dispatcher.dispatchOnce()).as("already processed").isZero();

        assertThat(consumer.bodies).singleElement().satisfies(b -> {
            assertThat(b.path("event_id").asString()).isEqualTo(id.toString());
            assertThat(b.path("event_type").asString()).isEqualTo("ticket.created");
            assertThat(b.at("/payload/ticket_id").asString()).isEqualTo("T-1");
        });
        assertThat(consumer.traceparents.get(0)).startsWith("00-4bf92f3577b34da6a3ce929d0e0e4736-");
        assertThat(jdbc.queryForObject("SELECT processed_at IS NOT NULL FROM outbox WHERE event_id = ?", Boolean.class, id)).isTrue();
    }

    @Test
    void failedDeliveryIsRetriedWithBackoffAndThenSucceeds() {
        UUID id = insert("ticket.created", null);
        consumer.status.set(500);

        assertThat(dispatcher.dispatchOnce()).isZero();
        var row = jdbc.queryForMap("SELECT attempts, last_error, processed_at, available_at > now() AS delayed FROM outbox WHERE event_id = ?", id);
        assertThat(row.get("attempts")).isEqualTo(1);
        assertThat(row.get("last_error")).isNotNull();
        assertThat(row.get("processed_at")).isNull();
        assertThat(row.get("delayed")).isEqualTo(true);

        consumer.status.set(202);
        assertThat(dispatcher.dispatchOnce()).as("still backing off").isZero();

        jdbc.update("UPDATE outbox SET available_at = now() - interval '1 second' WHERE event_id = ?", id);
        assertThat(dispatcher.dispatchOnce()).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT processed_at IS NOT NULL FROM outbox WHERE event_id = ?", Boolean.class, id)).isTrue();
    }

    @Test
    void eventsWithoutARouteAreLeftForAFutureConsumer() {
        UUID id = insert("tool_call.denied", null);

        assertThat(dispatcher.dispatchOnce()).isZero();

        assertThat(consumer.bodies).isEmpty();
        assertThat(jdbc.queryForObject("SELECT processed_at IS NULL AND attempts = 0 FROM outbox WHERE event_id = ?", Boolean.class, id)).isTrue();
    }
}
