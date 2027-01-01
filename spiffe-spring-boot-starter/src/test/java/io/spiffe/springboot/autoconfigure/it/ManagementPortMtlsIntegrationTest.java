package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.test.TestIdentitySource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * An Actuator server on its own port applies the SPIFFE bundle's allow-list, like the main server.
 */
class ManagementPortMtlsIntegrationTest {

    private static final String BOOT = "org.springframework.boot.";

    private static final String JETTY_SERVLET = BOOT
            + "jetty.autoconfigure.actuate.web.server.JettyServletManagementContextAutoConfiguration";

    private static final String JETTY_REACTIVE = BOOT
            + "jetty.autoconfigure.actuate.web.server.JettyReactiveManagementContextAutoConfiguration";

    private static final String TOMCAT_SERVLET = BOOT
            + "tomcat.autoconfigure.actuate.web.server.TomcatServletManagementContextAutoConfiguration,"
            + BOOT + "tomcat.autoconfigure.servlet.TomcatServletWebServerAutoConfiguration";

    private static final String TOMCAT_REACTIVE = BOOT
            + "tomcat.autoconfigure.actuate.web.server.TomcatReactiveManagementContextAutoConfiguration,"
            + BOOT + "tomcat.autoconfigure.reactive.TomcatReactiveWebServerAutoConfiguration";

    /** Every server is on the test classpath, so each case excludes the others. */
    static String excludes(String server) {
        String base = MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES;
        if (server.equals("jetty")) {
            return Arrays.stream(base.split(",")).filter(name -> !name.contains(".jetty."))
                    .collect(Collectors.joining(","))
                    + "," + TOMCAT_SERVLET + "," + JETTY_REACTIVE + "," + TOMCAT_REACTIVE;
        }
        return base + "," + JETTY_SERVLET + "," + JETTY_REACTIVE + "," + TOMCAT_REACTIVE;
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "tomcat, servlet", "jetty, servlet", "netty, reactive" })
    @DisplayName("spiffe.ssl.allowed-ids applies at the handshake on a separate management port")
    void allowListAppliesOnTheManagementPort(String server, String type) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class).run(
                "--spring.main.web-application-type=" + type, "--server.port=0", "--management.server.port=0",
                "--management.server.ssl.bundle=spiffe", "--management.server.ssl.client-auth=need",
                "--" + AbstractMtlsServerTest.SSL_ALLOWED_IDS, "--" + excludes(server))) {
            String url = "https://localhost:" + context.getEnvironment().getProperty("local.management.port")
                    + "/actuator/health";

            assertThat(client(AbstractMtlsServerTest.BOB).get(url).status()).isEqualTo(200);
            MtlsClientAccess dave = client(AbstractMtlsServerTest.DAVE);
            assertThatThrownBy(() -> dave.get(url)).isInstanceOf(Exception.class);
        }
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "tomcat, servlet", "jetty, servlet", "netty, reactive" })
    @DisplayName("spiffe.mtls.server.allowed-ids and rules apply on a separate management port, health excepted")
    void peerFilterAppliesOnTheManagementPort(String server, String type) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class).run(
                "--spring.main.web-application-type=" + type, "--server.port=0", "--management.server.port=0",
                "--management.server.base-path=/manage", "--management.endpoints.web.exposure.include=*",
                "--management.server.ssl.bundle=spiffe", "--management.server.ssl.client-auth=want",
                "--spiffe.mtls.server.allowed-ids=" + AbstractMtlsServerTest.BOB,
                "--spiffe.mtls.server.rules[0].paths=/actuator/metrics/**",
                "--spiffe.mtls.server.rules[0].allowed-ids=" + AbstractMtlsServerTest.DAVE, "--" + excludes(server))) {
            String actuator = "https://localhost:" + context.getEnvironment().getProperty("local.management.port")
                    + "/manage/actuator";
            MtlsClientAccess bob = client(AbstractMtlsServerTest.BOB);
            MtlsClientAccess dave = client(AbstractMtlsServerTest.DAVE);

            assertThat(bob.getWithoutCertificate(actuator + "/health").status()).isEqualTo(200);
            for (String path : List.of("/env", "/metrics", "/health/..;/env", "/health/%2e%2e/env")) {
                assertThat(bob.getWithoutCertificate(actuator + path).status()).as(path).isIn(400, 401);
            }
            assertThat(bob.get(actuator + "/env").status()).isEqualTo(200);
            assertThat(dave.get(actuator + "/env").status()).isEqualTo(403);
            assertThat(dave.get(actuator + "/metrics").status()).isEqualTo(200);
            assertThat(bob.get(actuator + "/metrics").status()).isEqualTo(403);
        }
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "tomcat, servlet", "netty, reactive" })
    @DisplayName("a plain HTTP management port refuses everything but health, as no caller has an X.509-SVID there")
    void plainManagementPort(String server, String type) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class).run(
                "--spring.main.web-application-type=" + type, "--server.port=0", "--management.server.port=0",
                "--management.endpoints.web.exposure.include=*",
                "--spiffe.mtls.server.allowed-ids=" + AbstractMtlsServerTest.BOB, "--" + excludes(server))) {
            String actuator = "http://localhost:" + context.getEnvironment().getProperty("local.management.port")
                    + "/actuator";
            assertThat(plainStatus(actuator + "/health")).isEqualTo(200);
            assertThat(plainStatus(actuator + "/env")).isEqualTo(401);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "tomcat", "jetty" })
    @DisplayName("with a servlet path on the main server, the probes on a separate management port still answer")
    void servletPathWithManagementPort(String server) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class).run(
                "--spring.main.web-application-type=servlet", "--server.port=0", "--management.server.port=0",
                "--spring.mvc.servlet.path=/api", "--management.endpoints.web.exposure.include=*",
                "--spiffe.mtls.server.allowed-ids=" + AbstractMtlsServerTest.BOB, "--" + excludes(server))) {
            String actuator = "http://localhost:" + context.getEnvironment().getProperty("local.management.port")
                    + "/actuator";
            assertThat(plainStatus(actuator + "/health")).isEqualTo(200);
            assertThat(plainStatus(actuator + "/health/liveness")).isEqualTo(200);
            assertThat(plainStatus(actuator + "/env")).isEqualTo(401);
        }
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "tomcat, servlet", "netty, reactive" })
    @DisplayName("with an Actuator base path of /, the probes on a separate management port answer without an SVID")
    void rootBasePathOnManagementPort(String server, String type) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class).run(
                "--spring.main.web-application-type=" + type, "--server.port=0", "--management.server.port=0",
                "--management.endpoints.web.base-path=/", "--management.endpoints.web.exposure.include=*",
                "--spiffe.mtls.server.allowed-ids=" + AbstractMtlsServerTest.BOB, "--" + excludes(server))) {
            String actuator = "http://localhost:" + context.getEnvironment().getProperty("local.management.port");
            assertThat(plainStatus(actuator + "/health")).isEqualTo(200);
            assertThat(plainStatus(actuator + "/health/liveness")).isEqualTo(200);
            assertThat(plainStatus(actuator + "/env")).isEqualTo(401);
        }
    }

    private static int plainStatus(String url) throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(url)).build(),
                HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    private static MtlsClientAccess client(String spiffeId) {
        return new MtlsClientAccess(new TestIdentitySource(MtlsTestApplication.PKI, spiffeId));
    }
}
