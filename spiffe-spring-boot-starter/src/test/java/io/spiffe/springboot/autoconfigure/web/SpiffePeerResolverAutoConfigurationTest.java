package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.web.SpiffePeer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webflux.autoconfigure.WebFluxAutoConfiguration;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.WebApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Tests that {@code @SpiffePeer} parameters are resolved by the starter even without a SPIFFE identity, so Spring never
 * binds them from the request.
 */
class SpiffePeerResolverAutoConfigurationTest {

    private static final AutoConfigurations AUTO_CONFIGURATIONS = AutoConfigurations.of(
            SpiffeWorkloadApiAutoConfiguration.class, SpiffeWebAutoConfiguration.class,
            SpiffePeerResolverAutoConfiguration.class);

    private final WebApplicationContextRunner servlet = new WebApplicationContextRunner()
            .withConfiguration(AUTO_CONFIGURATIONS)
            .withConfiguration(AutoConfigurations.of(WebMvcAutoConfiguration.class))
            .withUserConfiguration(PeerController.class);

    private final ReactiveWebApplicationContextRunner reactive = new ReactiveWebApplicationContextRunner()
            .withConfiguration(AUTO_CONFIGURATIONS)
            .withConfiguration(AutoConfigurations.of(WebFluxAutoConfiguration.class))
            .withUserConfiguration(PeerController.class);

    @Test
    @DisplayName("without an identity source the servlet resolver is registered and a spoofed ?caller= is not bound")
    void servletWithoutIdentity() {
        this.servlet.run(context -> {
            assertThat(context).doesNotHaveBean(SpiffeIdentitySource.class).hasBean("spiffePeerWebMvcConfigurer");
            MockMvc mvc = MockMvcBuilders.webAppContextSetup((WebApplicationContext) context).build();
            mvc.perform(get("/required").param("caller", "spiffe://x/y")).andExpect(status().isUnauthorized());
            mvc.perform(get("/id").param("caller", "spiffe://x/y")).andExpect(status().isUnauthorized());
            mvc.perform(get("/optional").param("caller", "spiffe://x/y"))
                    .andExpect(status().isOk()).andExpect(content().string("none"));
        });
    }

    @Test
    @DisplayName("without an identity source the reactive resolver is registered and a spoofed ?caller= is not bound")
    void reactiveWithoutIdentity() {
        this.reactive.run(context -> {
            assertThat(context).doesNotHaveBean(SpiffeIdentitySource.class).hasBean("spiffePeerWebFluxConfigurer");
            WebTestClient client = WebTestClient.bindToApplicationContext(context).build();
            client.get().uri("/required?caller=spiffe://x/y").exchange().expectStatus().isUnauthorized();
            client.get().uri("/id?caller=spiffe://x/y").exchange().expectStatus().isUnauthorized();
            client.get().uri("/optional?caller=spiffe://x/y").exchange().expectStatus().isOk()
                    .expectBody(String.class).isEqualTo("none");
        });
    }

    @Test
    @DisplayName("spiffe.enabled=false keeps the resolvers, so a spoofed ?caller= is still refused")
    void disabled() {
        this.servlet.withPropertyValues("spiffe.enabled=false").run(context -> {
            assertThat(context).hasBean("spiffePeerWebMvcConfigurer");
            MockMvc mvc = MockMvcBuilders.webAppContextSetup((WebApplicationContext) context).build();
            mvc.perform(get("/required").param("caller", "spiffe://x/y")).andExpect(status().isUnauthorized());
        });
        this.reactive.withPropertyValues("spiffe.enabled=false").run(context -> {
            assertThat(context).hasBean("spiffePeerWebFluxConfigurer");
            WebTestClient.bindToApplicationContext(context).build().get().uri("/required?caller=spiffe://x/y")
                    .exchange().expectStatus().isUnauthorized();
        });
    }

    @Test
    @DisplayName("a non-web application has no resolver")
    void notWeb() {
        new ApplicationContextRunner().withConfiguration(AUTO_CONFIGURATIONS)
                .run(context -> assertThat(context).doesNotHaveBean("spiffePeerWebMvcConfigurer")
                        .doesNotHaveBean("spiffePeerWebFluxConfigurer"));
    }

    @RestController
    static class PeerController {

        @GetMapping("/required")
        String required(@SpiffePeer String caller) {
            return caller;
        }

        @GetMapping("/id")
        String id(@SpiffePeer SpiffeId caller) {
            return caller.toString();
        }

        @GetMapping("/optional")
        String optional(@SpiffePeer(required = false) String caller) {
            return (caller != null) ? caller : "none";
        }
    }
}
