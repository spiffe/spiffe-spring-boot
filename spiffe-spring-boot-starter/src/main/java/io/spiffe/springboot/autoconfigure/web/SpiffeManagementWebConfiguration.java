package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import jakarta.servlet.Filter;
import org.springframework.beans.factory.HierarchicalBeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.actuate.autoconfigure.web.ManagementContextConfiguration;
import org.springframework.boot.actuate.autoconfigure.web.ManagementContextType;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.autoconfigure.condition.SearchStrategy;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Applies the startup check of client certificate verification, and in a servlet application the peer filter, to an
 * Actuator server on its own port.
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
    SpiffeClientCertificateCheck spiffeManagementClientCertificateCheck(ObjectProvider<SslBundles> bundles) {
        return new SpiffeClientCertificateCheck("management.server.ssl", bundles);
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass({ Filter.class, FilterRegistrationBean.class })
    @ConditionalOnBean(name = "spiffePeerAuthorizationFilter", search = SearchStrategy.ANCESTORS)
    static class Servlet {

        @Bean
        FilterRegistrationBean<?> spiffePeerAuthorizationFilter(HierarchicalBeanFactory beanFactory) {
            Object filter = beanFactory.getParentBeanFactory().getBean("spiffePeerAuthorizationFilter");
            if (filter instanceof FilterRegistrationBean<?> registration) {
                return registration;
            }
            FilterRegistrationBean<Filter> registration = new FilterRegistrationBean<>((Filter) filter);
            registration.setOrder(SpiffeWebAutoConfiguration.FILTER_ORDER);
            return registration;
        }
    }
}
