package dev.agentshield.gateway;

import java.time.Duration;
import java.util.Map;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Gateway settings bound from the {@code agentshield.*} namespace. */
@ConfigurationProperties("agentshield")
public record GatewayProperties(Opa opa, Map<String, String> upstreams) {

    public GatewayProperties {
        upstreams = upstreams == null ? Map.of() : Map.copyOf(upstreams);
    }

    public record Opa(String url, Duration timeout) {
        public Opa {
            timeout = timeout == null ? Duration.ofSeconds(2) : timeout;
        }
    }
}
