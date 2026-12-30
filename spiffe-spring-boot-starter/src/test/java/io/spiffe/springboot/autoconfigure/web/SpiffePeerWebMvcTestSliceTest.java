package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.web.SpiffePeer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Tests that a {@code @WebMvcTest} slice resolves {@code @SpiffePeer} as the application does.
 */
@WebMvcTest
class SpiffePeerWebMvcTestSliceTest {

    @Autowired
    private ApplicationContext context;

    @Autowired
    private MockMvc mvc;

    @Test
    @DisplayName("the slice includes the resolver, so a spoofed ?caller= is refused rather than bound")
    void resolverInSlice() throws Exception {
        assertThat(this.context.containsBean("spiffePeerWebMvcConfigurer")).isTrue();
        this.mvc.perform(get("/caller").param("caller", "spiffe://x/y")).andExpect(status().isUnauthorized());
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
