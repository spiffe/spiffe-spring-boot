package io.spiffe.springboot.autoconfigure.security;

import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.security.SpiffeAuthorization;
import io.spiffe.springboot.security.SpiffeHttpConfigurer;
import io.spiffe.springboot.security.SpiffeIdX509PrincipalExtractor;
import io.spiffe.springboot.web.internal.SpiffeClientCertificateTrust;
import io.spiffe.springboot.security.SpiffeServerHttpSecurity;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.security.web.authentication.preauth.x509.X509PrincipalExtractor;

/**
 * Contributes the SPIFFE X.509 principal extractor and the {@code spiffeAuthz} bean when Spring Security is present.
 * <p>
 * Active when Spring Security's web {@link X509PrincipalExtractor} is on the classpath and {@code spiffe.enabled} is
 * not {@code false}. Nothing here changes a security filter chain: the application opts in with
 * {@link SpiffeHttpConfigurer} ({@code http.with(spiffe(), withDefaults())}), or
 * {@link SpiffeServerHttpSecurity} in a WebFlux application, or plugs the extractor in itself.
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnClass(X509PrincipalExtractor.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
public class SpiffeSecurityAutoConfiguration {

    /**
     * Creates the {@link SpiffeIdX509PrincipalExtractor} bean.
     * <p>
     * Needs a {@link SpiffeIdentitySource}, as the startup check that the server verifies client certificates with a
     * SPIFFE bundle does, and refuses every certificate once a server asks for client certificates without a SPIFFE
     * bundle. Backs off when the application already defines a bean of type {@link SpiffeIdX509PrincipalExtractor}.
     *
     * @param trust whether client certificates may identify callers; absent outside a web application
     * @return the X.509 principal extractor that uses the peer's SPIFFE ID as the principal name
     */
    @Bean
    @ConditionalOnBean(SpiffeIdentitySource.class)
    @ConditionalOnMissingBean
    public SpiffeIdX509PrincipalExtractor spiffeIdX509PrincipalExtractor(
            ObjectProvider<SpiffeClientCertificateTrust> trust) {
        SpiffeClientCertificateTrust shared = trust.getIfAvailable();
        return shared != null ? new SpiffeIdX509PrincipalExtractor(shared) : new SpiffeIdX509PrincipalExtractor();
    }

    /**
     * Creates the {@link SpiffeAuthorization} bean, named {@value SpiffeAuthorization#BEAN_NAME}, for method security
     * expressions such as {@code @spiffeAuthz.hasId(authentication, 'spiffe://example.org/ns/ops/*')}.
     * <p>
     * Backs off when the application already defines a bean with that name.
     *
     * @return the SPIFFE ID checks for expressions
     */
    @Bean(SpiffeAuthorization.BEAN_NAME)
    @ConditionalOnMissingBean(name = SpiffeAuthorization.BEAN_NAME)
    public SpiffeAuthorization spiffeAuthz() {
        return new SpiffeAuthorization();
    }
}
