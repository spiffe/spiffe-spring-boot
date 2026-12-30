package io.spiffe.springboot.test.autoconfigure;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.test.TestApplication;
import io.spiffe.springboot.test.identity.SpiffeTestIdentitySource;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(classes = TestApplication.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "server.ssl.bundle=spiffe", "server.ssl.client-auth=need",
                "spiffe.mtls.server.allowed-ids=" + TestApplication.SERVER })
@AutoConfigureSpiffe(id = TestApplication.SERVER)
class AutoConfigureSpiffeServerTest {

    @LocalServerPort
    int port;

    @Autowired
    SpiffeIdentitySource identity;

    @Autowired
    SslBundles bundles;

    @Test
    void startsAnMtlsServerOnTheSpiffeBundleWithoutAnAgent() throws Exception {
        assertThat(this.identity).isInstanceOf(SpiffeTestIdentitySource.class);
        assertThat(this.identity.spiffeId()).hasToString(TestApplication.SERVER);
        // The test identity calls itself: it presents its SVID and is on the allow-list.
        HttpClient client = HttpClient.newBuilder().sslContext(this.bundles.getBundle("spiffe").createSslContext())
                .build();
        HttpResponse<String> response = client.send(
                HttpRequest.newBuilder(URI.create("https://localhost:" + this.port + "/who")).build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo(TestApplication.SERVER);
    }
}
