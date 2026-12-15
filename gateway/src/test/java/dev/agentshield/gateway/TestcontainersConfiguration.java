package dev.agentshield.gateway;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.test.context.DynamicPropertyRegistrar;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * Postgres provisioned with the same role setup as the Compose stack
 * ({@code deploy/postgres/init-roles.sh}): a schema owner for Flyway and a
 * least-privilege app role for runtime.
 */
@TestConfiguration(proxyBeanMethods = false)
class TestcontainersConfiguration {

    static final String OWNER_PASSWORD = "owner-test";
    static final String APP_PASSWORD = "app-test";

    @Bean
    PostgreSQLContainer postgresContainer() {
        return new PostgreSQLContainer(DockerImageName.parse("postgres:16.6-alpine"))
                .withEnv("AGENTSHIELD_OWNER_PASSWORD", OWNER_PASSWORD)
                .withEnv("AGENTSHIELD_APP_PASSWORD", APP_PASSWORD)
                .withCopyFileToContainer(
                        MountableFile.forHostPath("../deploy/postgres/init-roles.sh", 0755),
                        "/docker-entrypoint-initdb.d/10-init-roles.sh");
    }

    /** The real OPA with the real policies from {@code policies/}. */
    @Bean
    GenericContainer<?> opaContainer() {
        return new GenericContainer<>(DockerImageName.parse("openpolicyagent/opa:1.2.0"))
                .withCopyFileToContainer(MountableFile.forHostPath("../policies"), "/policies")
                .withCommand("run", "--server", "--addr=0.0.0.0:8181", "/policies")
                .withExposedPorts(8181)
                .waitingFor(Wait.forHttp("/health").forPort(8181));
    }

    @Bean(destroyMethod = "stop")
    StubUpstream stubUpstream() throws java.io.IOException {
        return new StubUpstream();
    }

    @Bean
    DynamicPropertyRegistrar upstreamProperties(GenericContainer<?> opaContainer, StubUpstream stub) {
        return registry -> {
            registry.add("agentshield.opa.url",
                    () -> "http://" + opaContainer.getHost() + ":" + opaContainer.getMappedPort(8181));
            for (String name : new String[] {"tickets", "incidents", "service-logs", "hr-records"}) {
                registry.add("agentshield.upstreams." + name, stub::url);
            }
        };
    }

    @Bean
    DynamicPropertyRegistrar postgresProperties(PostgreSQLContainer pg) {
        return registry -> {
            registry.add("spring.datasource.url", () -> jdbcUrl(pg));
            registry.add("spring.datasource.username", () -> "agentshield_app");
            registry.add("spring.datasource.password", () -> APP_PASSWORD);
            registry.add("spring.flyway.user", () -> "agentshield_owner");
            registry.add("spring.flyway.password", () -> OWNER_PASSWORD);
        };
    }

    static String jdbcUrl(PostgreSQLContainer pg) {
        return "jdbc:postgresql://" + pg.getHost() + ":" + pg.getMappedPort(5432) + "/agentshield";
    }
}
