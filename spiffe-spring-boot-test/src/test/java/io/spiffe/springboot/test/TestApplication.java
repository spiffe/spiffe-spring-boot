package io.spiffe.springboot.test;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.web.SpiffePeer;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * An application with one endpoint that answers with the caller's SPIFFE ID, on Spring MVC or WebFlux.
 */
@SpringBootConfiguration
@EnableAutoConfiguration
public class TestApplication {

    public static final String SERVER = "spiffe://example.org/ns/shop/sa/orders";

    public static final String BILLING = "spiffe://example.org/ns/shop/sa/billing";

    public static final String INTRUDER = "spiffe://example.org/ns/shop/sa/intruder";

    @RestController
    public static class WhoController {

        @GetMapping("/who")
        String who(@SpiffePeer SpiffeId caller) {
            return caller.toString();
        }
    }
}
