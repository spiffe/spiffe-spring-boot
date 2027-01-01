package io.spiffe.springboot.autoconfigure.it;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.http.client.HttpComponentsClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpRedirects;
import org.springframework.boot.restclient.autoconfigure.RestClientSsl;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webclient.autoconfigure.WebClientSsl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.reactive.function.client.WebClient;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A JWT-SVID sent over HTTPS does not follow a redirect to plain HTTP with Spring Boot's HTTP clients.
 */
@SpringBootTest(classes = { MtlsTestApplication.class, JwtSvidRedirectIntegrationTest.Redirecting.class },
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=servlet", "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=need", "spiffe.jwt.client.auto-apply=true",
                "spiffe.jwt.client.audiences.localhost=orders", MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES })
class JwtSvidRedirectIntegrationTest {

    private static final List<String> AUTHORIZATIONS = new CopyOnWriteArrayList<>();

    private static final List<String> HTTPS_AUTHORIZATIONS = new CopyOnWriteArrayList<>();

    private static HttpServer plain;

    @LocalServerPort
    int port;

    @Autowired
    RestClient.Builder restClient;

    @Autowired
    RestClientSsl restClientSsl;

    @Autowired
    ClientHttpRequestFactoryBuilder<?> factoryBuilder;

    @Autowired
    WebClient.Builder webClient;

    @Autowired
    WebClientSsl webClientSsl;

    @Autowired
    SslBundles bundles;

    @BeforeAll
    static void startPlainServer() throws IOException {
        plain = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        plain.createContext("/", exchange -> {
            AUTHORIZATIONS.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        plain.start();
    }

    @AfterAll
    static void stopPlainServer() {
        plain.stop(0);
    }

    @BeforeEach
    void clear() {
        AUTHORIZATIONS.clear();
        HTTPS_AUTHORIZATIONS.clear();
    }

    /** The token reached the HTTPS server, and the plain one got either no request or one without it. */
    private static void assertTokenStayedOnHttps(boolean followed) {
        assertThat(HTTPS_AUTHORIZATIONS).as("the token went to the HTTPS server").singleElement()
                .satisfies(value -> assertThat(value).startsWith("Bearer ey"));
        assertThat(AUTHORIZATIONS).as("what reached the plain server")
                .isEqualTo(followed ? List.of("null") : List.of());
    }

    private String url() {
        return "https://localhost:" + this.port + "/redirect?to=" + plain.getAddress().getPort();
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "default (Apache HttpClient 5), 302", "jdk, 302", "simple, 302", "jetty, 204", "reactor, 204" })
    @DisplayName("RestClient: the redirect to http:// is returned to the caller, or followed without the token")
    void restClient(String factory, int status) {
        RestClient.Builder builder = this.restClient.clone();
        if (factory.startsWith("default")) {
            assertThat(this.factoryBuilder).isInstanceOf(HttpComponentsClientHttpRequestFactoryBuilder.class);
            builder.apply(this.restClientSsl.fromBundle("spiffe"));
        } else {
            ClientHttpRequestFactoryBuilder<?> other = switch (factory) {
                case "jdk" -> ClientHttpRequestFactoryBuilder.jdk();
                case "jetty" -> ClientHttpRequestFactoryBuilder.jetty();
                case "reactor" -> ClientHttpRequestFactoryBuilder.reactor();
                default -> ClientHttpRequestFactoryBuilder.simple();
            };
            // FOLLOW is the most a setting can ask for; every client maps it to its usual redirect policy.
            builder.requestFactory(other.build(HttpClientSettings.ofSslBundle(this.bundles.getBundle("spiffe"))
                    .withRedirects(HttpRedirects.FOLLOW)));
        }
        RestClient client = builder.defaultStatusHandler(code -> true, (request, response) -> { }).build();
        assertThat(client.get().uri(url()).retrieve().toBodilessEntity().getStatusCode().value()).isEqualTo(status);
        assertTokenStayedOnHttps(status == 204);
    }

    @Test
    @DisplayName("WebClient on Reactor Netty: the redirect to http:// is followed without the token")
    void webClient() {
        WebClient client = this.webClient.clone().apply(this.webClientSsl.fromBundle("spiffe")).build();
        assertThat(client.get().uri(url()).retrieve().toBodilessEntity().block(Duration.ofSeconds(10))
                .getStatusCode().value()).isEqualTo(204);
        assertTokenStayedOnHttps(true);
    }

    @RestController
    static class Redirecting {

        @GetMapping("/redirect")
        ResponseEntity<Void> redirect(@RequestParam int to, @RequestHeader(name = HttpHeaders.AUTHORIZATION,
                required = false) String authorization) {
            HTTPS_AUTHORIZATIONS.add(String.valueOf(authorization));
            return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "http://localhost:" + to + "/")
                    .build();
        }
    }
}
