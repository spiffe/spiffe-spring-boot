---
description: "Test a Spring Boot application that uses SPIFFE Spring Boot without an agent: @AutoConfigureSpiffe for an in-memory identity, and spiffePeer(...) for MockMvc and WebTestClient."
---

# Testing Your Application

Tests rarely have a SPIFFE agent to talk to. `spiffe-spring-boot-test` gives the application under test an in-memory SPIFFE identity, so everything the starter configures around one (the `spiffe` SSL bundle, the peer authorization filter, `@SpiffePeer`, the JWT-SVID beans) works as it does in production, and lets MockMvc and `WebTestClient` call the application as any SPIFFE ID.

## Add the dependency

Add it at test scope, next to the starter, at the same version:

```xml title="Maven"
<dependency>
    <groupId>io.spiffe</groupId>
    <artifactId>spiffe-spring-boot-test</artifactId>
    <version>0.1.0-SNAPSHOT</version>
    <scope>test</scope>
</dependency>
```

```kotlin title="Gradle"
dependencies {
    testImplementation("io.spiffe:spiffe-spring-boot-test:0.1.0-SNAPSHOT")
}
```

## Give the application an identity { #auto-configure-spiffe }

Annotate the test class with `@AutoConfigureSpiffe`. It registers a `SpiffeTestIdentitySource` for `id` (default `spiffe://example.org/test`), issued by a throwaway trust domain that lives for the test run. The Workload API is never contacted, even when a socket exists, so a profile with `server.ssl.bundle=spiffe` and an allow-list starts without an agent:

```java
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
@ActiveProfiles("mtls")
@AutoConfigureSpiffe(id = "spiffe://example.org/ns/shop/sa/orders")
class OrdersApplicationTests {

    @Autowired
    SpiffeIdentitySource identity;

    @Test
    void startsWithItsIdentity() {
        assertThat(this.identity.spiffeId()).hasToString("spiffe://example.org/ns/shop/sa/orders");
    }

}
```

It works on `@SpringBootTest` and on slices such as `@WebMvcTest` and `@WebFluxTest`, to which it also adds the starter's auto-configurations. A `SpiffeIdentitySource` bean of the test's own takes precedence, and `spiffe.enabled=false` turns everything off.

The identity is a real one: its X.509-SVID chains to the trust domain's CA, which is the application's only trust bundle, and its JWT-SVIDs are signed with a key in its JWT bundle. Inject `SpiffeTestIdentitySource` to go further:

<!-- cols: 2,3 -->
| Method | Use |
|--------|-----|
| `rotate()` | Issue a new X.509-SVID, as an agent does; the SSL bundles follow. |
| `mintJwtSvid(subject, audience)` | A JWT-SVID for another workload of the trust domain, to call a JWT resource server under test as that workload. |
| `fetchJwtSvid(audience)` | The application's own JWT-SVID, as the starter's client interceptors attach it. |

## Call as a SPIFFE workload with MockMvc { #mockmvc }

MockMvc performs no TLS handshake, so `spiffePeer(...)` puts a client certificate for the given SPIFFE ID where the servlet container would. The peer authorization filter with its allow-list and rules, `@SpiffePeer` and Spring Security's X.509 authentication all see that caller:

```java
import static io.spiffe.springboot.test.web.SpiffeMockMvcRequestPostProcessors.spiffePeer;

@WebMvcTest(OrdersController.class)
@AutoConfigureSpiffe
@TestPropertySource(properties = "spiffe.mtls.server.allowed-ids=spiffe://example.org/ns/shop/sa/billing")
class OrdersControllerTests {

    @Autowired
    MockMvc mvc;

    @Test
    void billingMayReadOrders() throws Exception {
        this.mvc.perform(get("/orders").with(spiffePeer("spiffe://example.org/ns/shop/sa/billing")))
            .andExpect(status().isOk());
    }

    @Test
    void othersMayNot() throws Exception {
        this.mvc.perform(get("/orders").with(spiffePeer("spiffe://example.org/ns/shop/sa/web")))
            .andExpect(status().isForbidden());
        this.mvc.perform(get("/orders"))
            .andExpect(status().isUnauthorized()); // no client certificate at all
    }

}
```

## Call as a SPIFFE workload with WebTestClient { #webtestclient }

For WebFlux, apply the configurer of the same name with `mutateWith`. It works on a `WebTestClient` bound to the application context (as `@WebFluxTest` and `@AutoConfigureWebTestClient` provide), a controller or a router function:

```java
import static io.spiffe.springboot.test.web.SpiffeWebTestClientConfigurers.spiffePeer;

@WebFluxTest(OrdersController.class)
@AutoConfigureSpiffe
@TestPropertySource(properties = "spiffe.mtls.server.allowed-ids=spiffe://example.org/ns/shop/sa/billing")
class OrdersHandlerTests {

    @Autowired
    WebTestClient client;

    @Test
    void billingMayReadOrders() {
        this.client.mutateWith(spiffePeer("spiffe://example.org/ns/shop/sa/billing"))
            .get().uri("/orders").exchange()
            .expectStatus().isOk();
    }

}
```

> [!NOTE]
> A client bound to a running server (`WebTestClient.bindToServer()`, or `RANDOM_PORT` with a real HTTP client) goes through a real TLS handshake, which `spiffePeer(...)` cannot change. There, build the client's SSL context from the `spiffe` bundle (`SslBundles.getBundle("spiffe").createSslContext()`): it presents the test identity's own SVID.

## Next steps { .next-steps }

- [Choose who may call you](features.md#peer-authorization) and read the caller with `@SpiffePeer`.
- [See every module](modules.md) and what it depends on.
- [See how the starter itself is tested](testing.md).
