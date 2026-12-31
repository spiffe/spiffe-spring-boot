package io.spiffe.springboot.test.autoconfigure;

import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.test.context.PropertyMapping;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Gives a test application a SPIFFE identity without a Workload API, so everything the starter configures around one
 * switches on.
 * <p>
 * Registers a {@link io.spiffe.springboot.test.identity.SpiffeTestIdentitySource} for {@link #id()} as the
 * application's {@code SpiffeIdentitySource}, ahead of the Workload API auto-configuration, which then backs off even
 * when an agent socket exists. The {@code spiffe} SSL bundle, the peer authorization filter, {@code @SpiffePeer}, the
 * JWT-SVID beans, the health indicator and the metrics are then configured as they would be next to an agent, so
 * {@code server.ssl.bundle=spiffe} and an allow-list no longer fail startup. An identity source bean defined by the
 * test takes precedence, and {@code spiffe.enabled=false} turns everything off.
 * <p>
 * Works on {@code @SpringBootTest} and on test slices such as {@code @WebMvcTest} and {@code @WebFluxTest}, to which
 * it also adds the starter's auto-configurations. Pair it with
 * {@link io.spiffe.springboot.test.web.SpiffeMockMvcRequestPostProcessors#spiffePeer(String)} or
 * {@link io.spiffe.springboot.test.web.SpiffeWebTestClientConfigurers#spiffePeer(String)} to call the application as a
 * given SPIFFE ID.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Inherited
@ImportAutoConfiguration
@PropertyMapping("spiffe.test")
public @interface AutoConfigureSpiffe {

    /**
     * The SPIFFE ID of the test application; its trust domain is the one the application trusts.
     * <p>
     * Mapped to the {@code spiffe.test.id} property.
     *
     * @return the test application's SPIFFE ID
     */
    String id() default "spiffe://example.org/test";
}
