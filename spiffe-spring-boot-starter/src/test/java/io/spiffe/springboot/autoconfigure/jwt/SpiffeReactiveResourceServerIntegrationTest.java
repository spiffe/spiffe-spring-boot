package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that the reactive resource server accepts valid JWT-SVIDs and refuses the rest without saying why.
 */
@SpringBootTest(classes = SpiffeReactiveResourceServerIntegrationTest.App.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=reactive",
                "spiffe.jwt.resource-server.audiences=orders,invoices",
                "server.error.include-message=always", "spring.web.error.include-message=always",
                "logging.level.io.spiffe.springboot.jwt=debug",
                "spiffe.jwt.resource-server.allowed-ids=spiffe://example.org/ns/demo/*" })
@ExtendWith(OutputCaptureExtension.class)
class SpiffeReactiveResourceServerIntegrationTest {

    @LocalServerPort
    int port;

    @Autowired
    TestIdentitySource identity;

    @Autowired
    ReactiveJwtDecoder decoder;

    private HttpResponse<String> send(String token) throws Exception {
        return HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create("http://localhost:" + this.port
                + "/api/whoami")).header("Authorization", "Bearer " + token).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Test
    @DisplayName("a valid JWT-SVID reaches the handler")
    void valid() throws Exception {
        HttpResponse<String> response = send(this.identity.minter().mint("spiffe://example.org/ns/demo/sa/bob",
                List.of("invoices"), Duration.ofMinutes(5)));
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("spiffe://example.org/ns/demo/sa/bob");
    }

    @Test
    @DisplayName("a refused token's response names no accepted audience, allowed ID or reason, and a DEBUG log does")
    void refusalRevealsNothing(CapturedOutput output) throws Exception {
        assertThat(this.decoder).isInstanceOf(SpiffeReactiveJwtDecoder.class);
        for (String token : SpiffeResourceServerIntegrationTest.refusedTokens(this.identity.minter())) {
            HttpResponse<String> response = send(token);
            assertThat(response.statusCode()).isEqualTo(401);
            SpiffeResourceServerIntegrationTest.assertRevealsNothing(
                    response.headers().firstValue("WWW-Authenticate").orElseThrow(), response.body());
        }
        SpiffeResourceServerIntegrationTest.assertLoggedAtDebug(output);
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    static class App {

        @Bean(destroyMethod = "close")
        TestIdentitySource spiffeIdentitySource() {
            return new TestIdentitySource(TestPki.forTrustDomain("example.org"), "spiffe://example.org/ns/demo/sa/api");
        }

        @RestController
        static class Api {

            @GetMapping("/api/whoami")
            String whoami(@AuthenticationPrincipal Jwt jwt) {
                return jwt.getSubject();
            }
        }
    }
}
