package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import io.spiffe.springboot.web.internal.SpiffeClientCertificateTrust;
import jakarta.servlet.Filter;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.actuate.autoconfigure.web.ManagementContextConfiguration;
import org.springframework.boot.actuate.autoconfigure.web.ManagementContextType;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Applies the startup check of client certificate verification, and in a servlet application the peer filter, to an
 * Actuator server on its own port ({@code management.server.port}).
 * <p>
 * Spring Boot runs that server in a child context, which does not apply the main context's server customizers or
 * servlet filters, but does apply Spring Security's filter chain. That chain's SPIFFE X.509 authentication needs the
 * caller the peer filter records. A reactive child context already applies the main context's web filters.
 */
@ManagementContextConfiguration(value = ManagementContextType.CHILD, proxyBeanMethods = false)
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
class SpiffeManagementWebConfiguration {

    @Bean
    SpiffeClientCertificateCheck spiffeManagementClientCertificateCheck(ObjectProvider<SslBundles> bundles,
            SpiffeClientCertificateTrust trust, SpiffeProperties properties,
            ObjectProvider<SpiffeAuthorizationPolicy> policy) {
        return new SpiffeClientCertificateCheck("management.server.ssl", bundles, false, trust,
                SpiffeWebAutoConfiguration.authorizes(properties, policy));
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnBean(name = "spiffePeerAuthorizationFilter", value = FilterRegistrationBean.class)
    static class Servlet {

        @Bean
        FilterRegistrationBean<?> spiffeManagementPeerAuthorizationFilter(
                @Qualifier("spiffePeerAuthorizationFilter") FilterRegistrationBean<?> main) {
            // The starter's filter strips Spring MVC's servlet path, which the management server does not have.
            Filter filter = (main instanceof SpiffeWebAutoConfiguration.PeerFilterRegistration starter)
                    ? starter.managementFilter() : main.getFilter();
            FilterRegistrationBean<?> registration = new FilterRegistrationBean<>(filter);
            registration.setOrder(main.getOrder());
            registration.setEnabled(main.isEnabled());
            registration.setUrlPatterns(main.getUrlPatterns());
            registration.setDispatcherTypes(main.determineDispatcherTypes());
            return registration;
        }
    }
}
