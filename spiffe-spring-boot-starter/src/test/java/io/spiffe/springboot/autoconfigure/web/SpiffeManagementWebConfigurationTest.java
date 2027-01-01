package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import io.spiffe.springboot.web.SpiffePeerAuthorizationFilter;
import jakarta.servlet.DispatcherType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.web.servlet.FilterRegistrationBean;

import java.util.EnumSet;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for the copy of the peer filter registration made for a separate management port.
 */
class SpiffeManagementWebConfigurationTest {

    @Test
    @DisplayName("the management copy keeps the main registration's filter, order, URL patterns and dispatcher types")
    void copiesTheMainRegistration() {
        FilterRegistrationBean<SpiffePeerAuthorizationFilter> main = new FilterRegistrationBean<>(
                new SpiffePeerAuthorizationFilter(SpiffeAuthorizationPolicy.allowing(SpiffeIdMatcher.any()),
                        trustDomain -> null));
        main.setOrder(42);
        main.addUrlPatterns("/actuator/*");
        main.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ERROR);

        FilterRegistrationBean<?> copy = new SpiffeManagementWebConfiguration.Servlet()
                .spiffeManagementPeerAuthorizationFilter(main);

        assertThat(copy.getFilter()).isSameAs(main.getFilter());
        assertThat(copy.getOrder()).isEqualTo(42);
        assertThat(copy.getUrlPatterns()).containsExactly("/actuator/*");
        assertThat(copy.determineDispatcherTypes()).isEqualTo(EnumSet.of(DispatcherType.REQUEST, DispatcherType.ERROR));
    }
}
