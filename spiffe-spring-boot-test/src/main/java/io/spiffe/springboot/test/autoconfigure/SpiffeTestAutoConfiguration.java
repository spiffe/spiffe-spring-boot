package io.spiffe.springboot.test.autoconfigure;

import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.test.identity.SpiffeTestIdentitySource;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

/**
 * Registers the in-memory identity of {@link AutoConfigureSpiffe}; imported by that annotation only.
 * <p>
 * Runs before {@link SpiffeWorkloadApiAutoConfiguration}, which backs off once an identity source exists. Inactive
 * when {@code spiffe.enabled=false}.
 */
@AutoConfiguration(before = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
public class SpiffeTestAutoConfiguration {

    /**
     * Creates the test identity source for {@code spiffe.test.id}, unless the test defines a
     * {@link SpiffeIdentitySource} bean of its own.
     *
     * @param environment the environment {@code spiffe.test.id} is read from
     * @return the test identity source, closed with the context
     * @throws io.spiffe.exception.InvalidSpiffeIdException if {@code spiffe.test.id} is not a valid SPIFFE ID
     */
    @Bean(destroyMethod = "close")
    @ConditionalOnMissingBean(SpiffeIdentitySource.class)
    public SpiffeTestIdentitySource spiffeIdentitySource(Environment environment) {
        return new SpiffeTestIdentitySource(environment.getProperty("spiffe.test.id", "spiffe://example.org/test"));
    }
}
