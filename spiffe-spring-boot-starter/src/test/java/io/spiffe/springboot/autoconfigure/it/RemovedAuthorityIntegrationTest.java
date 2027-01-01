package io.spiffe.springboot.autoconfigure.it;

import com.google.protobuf.ByteString;
import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.provider.SpiffeTrustManager;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.springboot.test.internal.FakeWorkloadApiServer;
import io.spiffe.workloadapi.grpc.Workload;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * A running server stops trusting a federated partner that the Workload API no longer sends, even when that update has
 * no SVID for {@code spiffe.workload-api.svid-hint}.
 */
class RemovedAuthorityIntegrationTest {

    private static final String SERVER = "spiffe://example.org/ns/demo/sa/api";

    private static final String PARTNER = "spiffe://partner.org/ns/demo/sa/bob";

    private static final TrustDomain PARTNER_DOMAIN = TrustDomain.parse("partner.org");

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    private final TestPki partnerPki = TestPki.forTrustDomain("partner.org");

    private final TestIdentitySource partnerIdentity = new TestIdentitySource(this.partnerPki, PARTNER, this.pki);

    private final MtlsClientAccess partner = new MtlsClientAccess(this.partnerIdentity);

    @ParameterizedTest
    @ValueSource(strings = { "servlet", "reactive" })
    @DisplayName("a removed authority is refused, on a new connection and on a resumed session")
    void removedAuthority(String type) throws Exception {
        try (FakeWorkloadApiServer agent = FakeWorkloadApiServer.unixSocket()) {
            agent.pushX509(response("internal").putFederatedBundles("partner.org",
                    ByteString.copyFrom(this.partnerPki.caDer())).build());
            try (ConfigurableApplicationContext context = new SpringApplicationBuilder(App.class).run(
                    "--spring.main.web-application-type=" + type, "--server.port=0",
                    "--spiffe.workload-api.socket=" + agent.address(), "--spiffe.workload-api.svid-hint=internal",
                    "--server.ssl.bundle=spiffe", "--server.ssl.client-auth=need",
                    "--spiffe.ssl.allowed-ids=spiffe://partner.org",
                    "--" + MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES)) {
                String url = "https://localhost:" + context.getEnvironment().getProperty("local.server.port")
                        + "/hello";
                SSLContext resuming = SSLContext.getInstance("TLS");
                resuming.init(new KeyManager[] { new SpiffeKeyManager(this.partnerIdentity) }, new TrustManager[] {
                        new SpiffeTrustManager(this.partnerIdentity, SpiffeIdMatcher.any()) }, null);
                long created = sessionCreation(url, resuming);
                Thread.sleep(5);
                assertThat(sessionCreation(url, resuming)).as("the session is resumed").isEqualTo(created);

                agent.pushX509(response("external").build());

                SpiffeIdentitySource source = context.getBean(SpiffeIdentitySource.class);
                await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> assertThat(source.x509Bundles().getBundles())
                        .doesNotContainKey(PARTNER_DOMAIN));
                assertThatThrownBy(() -> this.partner.get(url)).as("new connection").isInstanceOf(IOException.class);
                assertThatThrownBy(() -> sessionCreation(url, resuming)).as("resumed session")
                        .isInstanceOf(IOException.class);
                assertThat(source.spiffeId()).hasToString(SERVER);
            }
        }
    }

    /** Calls the server on a new connection and returns when its TLS session was created, which resuming keeps. */
    private static long sessionCreation(String url, SSLContext context) throws IOException {
        HttpsURLConnection connection = (HttpsURLConnection) URI.create(url).toURL().openConnection();
        connection.setSSLSocketFactory(context.getSocketFactory());
        connection.setHostnameVerifier((host, session) -> true);
        connection.setRequestProperty("Connection", "close");
        try (InputStream body = connection.getInputStream()) {
            SSLSession session = connection.getSSLSession().orElseThrow();
            body.readAllBytes();
            return session.getCreationTime();
        }
    }

    private Workload.X509SVIDResponse.Builder response(String hint) {
        TestPki.Issued issued = this.pki.issue(SERVER);
        return Workload.X509SVIDResponse.newBuilder().addSvids(Workload.X509SVID.newBuilder().setSpiffeId(SERVER)
                .setHint(hint).setX509Svid(ByteString.copyFrom(issued.chainDer()))
                .setX509SvidKey(ByteString.copyFrom(issued.keyPkcs8()))
                .setBundle(ByteString.copyFrom(this.pki.caDer())));
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @RestController
    static class App {

        @GetMapping("/hello")
        String hello() {
            return "hello";
        }
    }
}
