package io.spiffe.springboot.autoconfigure.security;

import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.springboot.web.SpiffePeers;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The WebFlux peer filter runs ahead of Spring Security, as the servlet one does.
 */
@SpringBootTest(classes = SpiffePeerWebFilterOrderIntegrationTest.App.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = { "spring.main.web-application-type=reactive", "server.ssl.bundle=spiffe",
                "server.ssl.client-auth=want",
                "spiffe.mtls.server.allowed-ids=" + SpiffePeerWebFilterOrderIntegrationTest.BOB })
class SpiffePeerWebFilterOrderIntegrationTest {

    static final TestPki PKI = TestPki.forTrustDomain("example.org");

    static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    static final String CAROL = "spiffe://example.org/ns/demo/sa/carol";

    @LocalServerPort
    int port;

    @Autowired
    TestIdentitySource server;

    private int status(String path, String spiffeId) throws Exception {
        return SecurityTestClient.call("https://localhost:" + this.port + path, this.server,
                new TestIdentitySource(PKI, spiffeId), null).statusCode();
    }

    @Test
    @DisplayName("Spring Security's rules can read the caller's SPIFFE ID the filter recorded")
    void securitySeesThePeer() throws Exception {
        assertThat(status("/hello", BOB)).isEqualTo(200);
    }

    @Test
    @DisplayName("a caller that is not on the allow-list is refused before Spring Security answers it")
    void refusedBeforeSecurity() throws Exception {
        assertThat(status("/login", BOB)).isEqualTo(200);
        assertThat(status("/login", CAROL)).isEqualTo(403);
    }

    @SpringBootConfiguration
    @EnableAutoConfiguration
    @EnableWebFluxSecurity
    static class App {

        @Bean(destroyMethod = "close")
        TestIdentitySource spiffeIdentitySource() {
            return new TestIdentitySource(PKI, "spiffe://example.org/ns/demo/sa/server");
        }

        @Bean
        SecurityWebFilterChain security(ServerHttpSecurity http) {
            return http
                    .authenticationManager(authentication -> Mono.empty())
                    .formLogin(login -> {
                    })
                    .authorizeExchange(exchanges -> exchanges.anyExchange().access((authentication, context) ->
                            Mono.just(new AuthorizationDecision(
                                    context.getExchange().getAttributes().containsKey(SpiffePeers.ATTRIBUTE)))))
                    .build();
        }

        @RestController
        static class Api {

            @GetMapping("/hello")
            String hello() {
                return "hello";
            }
        }
    }
}
