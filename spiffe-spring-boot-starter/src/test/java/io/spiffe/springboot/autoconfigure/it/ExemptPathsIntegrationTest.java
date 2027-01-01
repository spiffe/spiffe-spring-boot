package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.test.TestIdentitySource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Which paths a running server answers without an X.509-SVID when {@code spiffe.mtls.server.allowed-ids} is set.
 */
class ExemptPathsIntegrationTest {

    private final MtlsClientAccess bob = client(AbstractMtlsServerTest.BOB);

    private final MtlsClientAccess dave = client(AbstractMtlsServerTest.DAVE);

    @ParameterizedTest
    @ValueSource(strings = { "servlet", "reactive" })
    @DisplayName("by default only the health endpoints, not the other Actuator endpoints or the error page")
    void healthOnly(String type) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class).run(
                "--spring.main.web-application-type=" + type, "--server.port=0", "--server.ssl.bundle=spiffe",
                "--server.ssl.client-auth=want", "--management.endpoints.web.exposure.include=*",
                "--management.endpoint.health.probes.enabled=true",
                "--spiffe.mtls.server.allowed-ids=" + AbstractMtlsServerTest.BOB,
                "--" + MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES)) {
            String base = "https://localhost:" + context.getEnvironment().getProperty("local.server.port");
            for (String path : List.of("/actuator/health", "/actuator/health/liveness")) {
                assertThat(this.dave.getWithoutCertificate(base + path).status()).as(path).isEqualTo(200);
            }
            for (String path : List.of("/actuator", "/actuator/env", "/actuator/beans", "/actuator/healthz", "/error",
                    "/actuator/health/../env", "/actuator/health/..;/env", "/actuator/health/%2e%2e/env")) {
                assertThat(this.dave.getWithoutCertificate(base + path).status()).as(path).isIn(400, 401);
                assertThat(this.dave.get(base + path).status()).as("dave on " + path).isIn(400, 403);
            }
            assertThat(this.bob.get(base + "/actuator/env").status()).isEqualTo(200);
            assertThat(this.dave.getWithoutCertificate(base + "/hello").status()).as("status is kept").isEqualTo(401);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "servlet", "reactive" })
    @DisplayName("a remapped health endpoint and the /livez and /readyz paths Actuator adds on the main port")
    void remappedHealthAndAdditionalPaths(String type) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class).run(
                "--spring.main.web-application-type=" + type, "--server.port=0", "--server.ssl.bundle=spiffe",
                "--server.ssl.client-auth=want", "--management.endpoints.web.exposure.include=*",
                "--management.endpoints.web.path-mapping.health=status",
                "--management.endpoint.health.probes.add-additional-paths=true",
                "--spiffe.mtls.server.allowed-ids=" + AbstractMtlsServerTest.BOB,
                "--" + MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES)) {
            String base = "https://localhost:" + context.getEnvironment().getProperty("local.server.port");
            for (String path : List.of("/actuator/status", "/actuator/status/liveness", "/livez", "/readyz")) {
                assertThat(this.dave.getWithoutCertificate(base + path).status()).as(path).isEqualTo(200);
            }
            for (String path : List.of("/actuator/health", "/actuator/env", "/livez/x")) {
                assertThat(this.dave.getWithoutCertificate(base + path).status()).as(path).isIn(400, 401);
            }
        }
    }

    private static MtlsClientAccess client(String spiffeId) {
        return new MtlsClientAccess(new TestIdentitySource(MtlsTestApplication.PKI, spiffeId));
    }
}
