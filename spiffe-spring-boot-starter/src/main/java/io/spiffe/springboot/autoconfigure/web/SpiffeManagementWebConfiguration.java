package io.spiffe.springboot.autoconfigure.web;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.actuate.autoconfigure.web.ManagementContextConfiguration;
import org.springframework.boot.actuate.autoconfigure.web.ManagementContextType;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;

/**
 * Runs the servlet peer filter on an Actuator server on its own port ({@code management.server.port}) too.
 * <p>
 * Spring Boot runs that server in a child context, which does not take the main context's servlet filters. A reactive
 * one does take its web filters, so WebFlux needs nothing here.
 */
@ManagementContextConfiguration(value = ManagementContextType.CHILD, proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnBean(name = "spiffePeerAuthorizationFilter", value = FilterRegistrationBean.class)
class SpiffeManagementWebConfiguration {

    @Bean
    FilterRegistrationBean<?> spiffeManagementPeerAuthorizationFilter(
            @Qualifier("spiffePeerAuthorizationFilter") FilterRegistrationBean<?> main) {
        FilterRegistrationBean<?> registration = new FilterRegistrationBean<>(main.getFilter());
        registration.setOrder(main.getOrder());
        registration.setEnabled(main.isEnabled());
        registration.setUrlPatterns(main.getUrlPatterns());
        registration.setDispatcherTypes(main.determineDispatcherTypes());
        return registration;
    }
}
