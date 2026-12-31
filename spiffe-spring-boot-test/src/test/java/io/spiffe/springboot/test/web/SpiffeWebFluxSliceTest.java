package io.spiffe.springboot.test.web;

import io.spiffe.springboot.test.TestApplication;
import io.spiffe.springboot.test.autoconfigure.AutoConfigureSpiffe;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webflux.test.autoconfigure.WebFluxTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;

import static io.spiffe.springboot.test.web.SpiffeWebTestClientConfigurers.spiffePeer;

@WebFluxTest(TestApplication.WhoController.class)
@AutoConfigureSpiffe
@TestPropertySource(properties = "spiffe.mtls.server.allowed-ids=" + TestApplication.BILLING)
class SpiffeWebFluxSliceTest {

    @Autowired
    WebTestClient client;

    @Test
    void theSliceEnforcesTheAllowList() {
        this.client.mutateWith(spiffePeer(TestApplication.BILLING)).get().uri("/who").exchange()
                .expectStatus().isOk()
                .expectBody(String.class).isEqualTo(TestApplication.BILLING);
        this.client.mutateWith(spiffePeer(TestApplication.INTRUDER)).get().uri("/who").exchange()
                .expectStatus().isForbidden();
    }
}
