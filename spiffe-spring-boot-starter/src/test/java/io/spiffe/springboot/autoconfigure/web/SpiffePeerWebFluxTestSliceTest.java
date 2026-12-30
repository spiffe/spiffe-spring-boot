package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.web.SpiffePeer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that a {@code @WebFluxTest} slice resolves {@code @SpiffePeer} as the application does.
 */
@WebFluxTest
class SpiffePeerWebFluxTestSliceTest {

    @Autowired
    private ApplicationContext context;

    @Test
    @DisplayName("the slice includes the resolver, so a spoofed ?caller= is refused rather than bound")
    void resolverInSlice() {
        assertThat(this.context.containsBean("spiffePeerWebFluxConfigurer")).isTrue();
        WebTestClient.bindToApplicationContext(this.context).build().get().uri("/caller?caller=spiffe://x/y")
                .exchange().expectStatus().isUnauthorized();
    }

    @SpringBootConfiguration
    @Import(CallerController.class)
    static class App {
    }

    @RestController
    static class CallerController {

        @GetMapping("/caller")
        String caller(@SpiffePeer String caller) {
            return caller;
        }
    }
}
