package io.spiffe.springboot.autoconfigure.jwt;

import com.sun.net.httpserver.HttpServer;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.restclient.RestTemplateBuilder;
import org.springframework.boot.restclient.autoconfigure.RestClientAutoConfiguration;
import org.springframework.boot.restclient.autoconfigure.RestTemplateAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.webclient.autoconfigure.WebClientAutoConfiguration;
import org.springframework.context.ApplicationContext;
import org.springframework.web.client.RestClient;
import org.springframework.web.reactive.function.client.WebClient;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * JWT-SVIDs do not reach a running plain HTTP server unless the application opts in.
 */
class SpiffeJwtPlainHttpIntegrationTest {

    private final List<String> authorizations = new CopyOnWriteArrayList<>();

    private HttpServer server;

    private String url;

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SpiffeJwtClientAutoConfiguration.class,
                    RestClientAutoConfiguration.class, RestTemplateAutoConfiguration.class,
                    WebClientAutoConfiguration.class))
            .withBean(SpiffeIdentitySource.class, () -> new TestIdentitySource(TestPki.forTrustDomain("example.org"),
                    "spiffe://example.org/app"))
            .withPropertyValues("spiffe.jwt.client.auto-apply=true");

    @BeforeEach
    void start() throws IOException {
        this.server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        this.server.createContext("/", exchange -> {
            this.authorizations.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });
        this.server.start();
        this.url = "http://localhost:" + this.server.getAddress().getPort() + "/";
    }

    @AfterEach
    void stop() {
        this.server.stop(0);
    }

    @Test
    @DisplayName("a call that would send a JWT-SVID over plain HTTP fails, and nothing reaches the server")
    void refused() {
        this.runner.withPropertyValues("spiffe.jwt.client.audiences.localhost=orders").run(context -> {
            for (Map.Entry<String, Runnable> call : calls(context).entrySet()) {
                assertThatThrownBy(call.getValue()::run).as(call.getKey()).isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("spiffe.jwt.client.allow-plain-http");
            }
            assertThat(this.authorizations).isEmpty();
        });
    }

    @Test
    @DisplayName("a call with no audience, which carries no JWT-SVID, still works over plain HTTP")
    void noAudience() {
        this.runner.run(context -> {
            calls(context).values().forEach(Runnable::run);
            assertThat(this.authorizations).hasSize(3).containsOnly("null");
        });
    }

    @Test
    @DisplayName("spiffe.jwt.client.allow-plain-http=true sends the JWT-SVID over plain HTTP")
    void optIn() {
        this.runner.withPropertyValues("spiffe.jwt.client.audiences.localhost=orders",
                "spiffe.jwt.client.allow-plain-http=true").run(context -> {
                    calls(context).values().forEach(Runnable::run);
                    assertThat(this.authorizations).hasSize(3).allMatch(value -> value.startsWith("Bearer ey"));
                });
    }

    @SuppressWarnings("removal")
    private Map<String, Runnable> calls(ApplicationContext context) {
        return Map.of(
                "RestClient", () -> context.getBean(RestClient.Builder.class).build().get().uri(this.url).retrieve()
                        .toBodilessEntity(),
                "RestTemplate", () -> context.getBean(RestTemplateBuilder.class).build()
                        .getForEntity(this.url, String.class),
                "WebClient", () -> context.getBean(WebClient.Builder.class).build().get().uri(this.url).retrieve()
                        .toBodilessEntity().block());
    }
}
