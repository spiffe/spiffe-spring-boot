package io.spiffe.springboot.test.guide;

import io.spiffe.springboot.test.TestApplication;
import io.spiffe.springboot.test.autoconfigure.AutoConfigureSpiffe;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The guide's mtls profile under @AutoConfigureSpiffe, with no agent: the server speaks mTLS on the spiffe bundle.
 */
@SpringBootTest(classes = TestApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.config.name=guide", "spiffe.workload-api.known-sockets=/nonexistent/agent.sock" })
@ActiveProfiles("mtls")
@AutoConfigureSpiffe(id = TestApplication.SERVER)
class GettingStartedMtlsProfileTest {

    @LocalServerPort
    int port;

    @Autowired
    SslBundles bundles;

    @Test
    void theMtlsProfileServesTheSpiffeBundle() throws Exception {
        HttpClient client = HttpClient.newBuilder().sslContext(this.bundles.getBundle("spiffe").createSslContext())
                .build();
        HttpResponse<String> response = client.send(
                HttpRequest.newBuilder(URI.create("https://localhost:" + this.port + "/who")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo(TestApplication.SERVER);
        assertThat(response.sslSession()).isPresent();
    }
}
