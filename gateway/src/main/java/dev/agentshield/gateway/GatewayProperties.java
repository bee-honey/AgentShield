package dev.agentshield.gateway;

import java.time.Duration;
import java.util.Map;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Gateway settings bound from the {@code agentshield.*} namespace. */
@ConfigurationProperties("agentshield")
public record GatewayProperties(Opa opa, Map<String, String> upstreams, Dispatch dispatch) {

    public GatewayProperties {
        upstreams = upstreams == null ? Map.of() : Map.copyOf(upstreams);
        dispatch = dispatch == null ? new Dispatch(true, null) : dispatch;
    }

    /** Outbox delivery: event type to consumer URL. */
    public record Dispatch(boolean enabled, Map<String, String> routes) {
        public Dispatch {
            routes = routes == null ? Map.of() : Map.copyOf(routes);
        }
    }

    public record Opa(String url, Duration timeout) {
        public Opa {
            timeout = timeout == null ? Duration.ofSeconds(2) : timeout;
        }
    }
}
