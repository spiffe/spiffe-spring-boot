package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Callers that try to get past the peer filter of a running server whose client certificates are optional, on Tomcat
 * and on Reactor Netty.
 */
class OptionalClientCertificateIntegrationTest {

    private static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    private static final String CAROL = "spiffe://example.org/ns/demo/sa/carol";

    private static final String RULE_FOR_BOB = "--spiffe.mtls.server.rules[0].allowed-ids=" + BOB;

    private static final String RULE_PATH = "--spiffe.mtls.server.rules[0].paths=/hello";

    private final MtlsClientAccess bob = client(MtlsTestApplication.PKI, BOB);

    private final MtlsClientAccess carol = client(MtlsTestApplication.PKI, CAROL);

    private static MtlsClientAccess client(TestPki pki, String spiffeId) {
        return new MtlsClientAccess(new TestIdentitySource(pki, spiffeId));
    }

    private static ConfigurableApplicationContext start(String type, String... settings) {
        List<String> arguments = new ArrayList<>(List.of("--spring.main.web-application-type=" + type,
                "--server.port=0", "--server.ssl.bundle=spiffe", "--server.ssl.client-auth=want",
                "--" + MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES));
        arguments.addAll(List.of(settings));
        return new SpringApplicationBuilder(MtlsTestApplication.class).run(arguments.toArray(String[]::new));
    }

    private static String url(ConfigurableApplicationContext context, String path) {
        return "https://localhost:" + context.getEnvironment().getProperty("local.server.port") + path;
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "servlet", "reactive" })
    @DisplayName("allowed-ids=* lets in any authenticated SPIFFE ID, and refuses a caller without a certificate")
    void anySpiffeIdMeansAnAuthenticatedOne(String type) throws Exception {
        try (ConfigurableApplicationContext context = start(type, "--spiffe.mtls.server.allowed-ids=*")) {
            String url = url(context, "/actuator-like/ping");
            assertThat(this.carol.get(url).status()).isEqualTo(200);
            assertThat(this.carol.getWithoutCertificate(url).status()).isEqualTo(401);

            MtlsClientAccess forged = client(TestPki.forTrustDomain("example.org"), BOB);
            assertThatThrownBy(() -> forged.get(url)).as("a certificate from another CA")
                    .isInstanceOf(IOException.class);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "servlet", "reactive" })
    @DisplayName("unmatched-requests=deny refuses every caller where no rule matches")
    void unmatchedRequestsDenied(String type) throws Exception {
        try (ConfigurableApplicationContext context = start(type, RULE_PATH, RULE_FOR_BOB,
                "--spiffe.mtls.server.unmatched-requests=deny")) {
            assertThat(this.bob.get(url(context, "/hello")).status()).isEqualTo(200);
            assertThat(this.carol.get(url(context, "/hello")).status()).isEqualTo(403);
            assertThat(this.bob.get(url(context, "/actuator-like/ping")).status()).isEqualTo(403);
            assertThat(this.bob.getWithoutCertificate(url(context, "/actuator-like/ping")).status()).isEqualTo(401);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "servlet", "reactive" })
    @DisplayName("unmatched-requests=allow opens the other paths only")
    void unmatchedRequestsAllowed(String type) throws Exception {
        try (ConfigurableApplicationContext context = start(type, RULE_PATH, RULE_FOR_BOB,
                "--spiffe.mtls.server.unmatched-requests=allow")) {
            assertThat(this.bob.getWithoutCertificate(url(context, "/actuator-like/ping")).status()).isEqualTo(200);
            assertThat(this.bob.getWithoutCertificate(url(context, "/hello")).status()).isEqualTo(401);
            assertThat(this.carol.get(url(context, "/hello")).status()).isEqualTo(403);
        }
    }
}
