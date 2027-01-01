package io.spiffe.springboot.test.web;

import io.spiffe.exception.InvalidSpiffeIdException;
import io.spiffe.springboot.test.TestApplication;
import io.spiffe.springboot.test.autoconfigure.AutoConfigureSpiffe;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

import static io.spiffe.springboot.test.web.SpiffeMockMvcRequestPostProcessors.spiffePeer;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = TestApplication.class, properties = {
        "server.ssl.bundle=spiffe",
        "spiffe.mtls.server.allowed-ids=" + TestApplication.BILLING + ","
                + SpiffeMockMvcRequestPostProcessorsTest.PARTNER })
@AutoConfigureMockMvc
@AutoConfigureSpiffe(id = TestApplication.SERVER)
class SpiffeMockMvcRequestPostProcessorsTest {

    static final String PARTNER = "spiffe://partner.example/ns/billing/sa/api";

    @Autowired
    MockMvc mvc;

    @Test
    void anAllowedCallerOfAnotherTrustDomainPassesAsIfFederated() throws Exception {
        this.mvc.perform(get("/who").with(spiffePeer(PARTNER)))
                .andExpect(status().isOk())
                .andExpect(content().string(PARTNER));
    }

    @Test
    void anAllowedCallerPassesAndIsSeenByAtSpiffePeer() throws Exception {
        this.mvc.perform(get("/who").with(spiffePeer(TestApplication.BILLING)))
                .andExpect(status().isOk())
                .andExpect(content().string(TestApplication.BILLING));
    }

    @Test
    void aCallerOffTheAllowListIsForbidden() throws Exception {
        this.mvc.perform(get("/who").with(spiffePeer(TestApplication.INTRUDER))).andExpect(status().isForbidden());
    }

    @Test
    void aRequestWithoutCallerIsUnauthorized() throws Exception {
        this.mvc.perform(get("/who")).andExpect(status().isUnauthorized());
    }

    @Test
    void rejectsAnInvalidSpiffeId() {
        assertThatThrownBy(() -> spiffePeer("https://example.org/billing"))
                .isInstanceOf(InvalidSpiffeIdException.class);
    }
}
