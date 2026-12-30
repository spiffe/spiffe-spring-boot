package io.spiffe.springboot.test.web;

import io.spiffe.springboot.test.TestApplication;
import io.spiffe.springboot.test.autoconfigure.AutoConfigureSpiffe;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static io.spiffe.springboot.test.web.SpiffeMockMvcRequestPostProcessors.spiffePeer;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(TestApplication.WhoController.class)
@AutoConfigureSpiffe
@TestPropertySource(properties = "spiffe.mtls.server.allowed-ids=" + TestApplication.BILLING)
class SpiffeWebMvcSliceTest {

    @Autowired
    MockMvc mvc;

    @Test
    void theSliceEnforcesTheAllowList() throws Exception {
        this.mvc.perform(get("/who").with(spiffePeer(TestApplication.BILLING)))
                .andExpect(status().isOk())
                .andExpect(content().string(TestApplication.BILLING));
        this.mvc.perform(get("/who").with(spiffePeer(TestApplication.INTRUDER))).andExpect(status().isForbidden());
    }
}
