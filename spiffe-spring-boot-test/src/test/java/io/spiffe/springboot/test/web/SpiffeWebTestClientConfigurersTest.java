package io.spiffe.springboot.test.web;

import io.spiffe.springboot.test.TestApplication;
import io.spiffe.springboot.test.autoconfigure.AutoConfigureSpiffe;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.test.web.reactive.server.WebTestClient;

import static io.spiffe.springboot.test.web.SpiffeWebTestClientConfigurers.spiffePeer;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest(classes = TestApplication.class, properties = { "spring.main.web-application-type=reactive",
        "spiffe.mtls.server.allowed-ids=" + TestApplication.BILLING })
@AutoConfigureWebTestClient
@AutoConfigureSpiffe(id = TestApplication.SERVER)
class SpiffeWebTestClientConfigurersTest {

    @Autowired
    WebTestClient client;

    @Test
    void anAllowedCallerPassesAndIsSeenByAtSpiffePeer() {
        this.client.mutateWith(spiffePeer(TestApplication.BILLING)).get().uri("/who").exchange()
                .expectStatus().isOk()
                .expectBody(String.class).isEqualTo(TestApplication.BILLING);
    }

    @Test
    void aCallerOffTheAllowListIsForbidden() {
        this.client.mutateWith(spiffePeer(TestApplication.INTRUDER)).get().uri("/who").exchange()
                .expectStatus().isForbidden();
    }

    @Test
    void anExchangeWithoutCallerIsUnauthorized() {
        this.client.get().uri("/who").exchange().expectStatus().isUnauthorized();
    }

    @Test
    void refusesAClientBoundToALiveServer() {
        assertThatThrownBy(() -> WebTestClient.bindToServer().apply(spiffePeer(TestApplication.BILLING)))
                .isInstanceOf(IllegalStateException.class);
    }
}
