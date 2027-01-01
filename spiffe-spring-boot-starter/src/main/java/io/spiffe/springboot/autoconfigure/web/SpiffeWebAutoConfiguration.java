package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import io.spiffe.springboot.web.SpiffePeerAuthorizationFilter;
import io.spiffe.springboot.web.SpiffePeerDenialListener;
import io.spiffe.springboot.web.SpiffePeerWebFilter;
import io.spiffe.springboot.web.internal.SpiffeRuleAuthorizationPolicy;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.web.server.WebFilter;

import java.util.ArrayList;
import java.util.List;

/**
 * Puts the mTLS caller's SPIFFE ID on every request and enforces spiffe.mtls.server.allowed-ids.
 * <p>
 * Active when a {@link SpiffeIdentitySource} bean exists and {@code spiffe.enabled} is not {@code false}. In a servlet
 * web application it registers a {@link SpiffePeerAuthorizationFilter} (ordered ahead of Spring Security, and backing
 * off when a bean named {@code spiffePeerAuthorizationFilter} exists). In a reactive web application it registers a
 * {@link SpiffePeerWebFilter} (ordered ahead of Spring Security too, and backing off when a bean of that type exists).
 * {@code @SpiffePeer} parameters are resolved by {@link SpiffePeerResolverAutoConfiguration}, which needs no identity
 * source.
 * Both filters ask the {@link SpiffeAuthorizationPolicy} bean, by default a {@code SpiffeRuleAuthorizationPolicy} built
 * from {@code spiffe.mtls.server.allowed-ids} and {@code spiffe.mtls.server.rules}. They use
 * {@code spiffe.mtls.server.mode} and {@code spiffe.mtls.server.exclude-paths}, which defaults to everything under the
 * Actuator base path ({@code management.endpoints.web.base-path}) and the error page ({@code server.error.path}).
 * <p>
 * Startup fails when the embedded server asks for client certificates ({@code server.ssl.client-auth} {@code want} or
 * {@code need}) without verifying them with a SPIFFE bundle, since the filters trust the SPIFFE ID of every client
 * certificate the server accepts.
 */
@AutoConfiguration(after = SpiffeWorkloadApiAutoConfiguration.class)
@ConditionalOnBean(SpiffeIdentitySource.class)
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
@EnableConfigurationProperties(SpiffeProperties.class)
public class SpiffeWebAutoConfiguration {

    // Ahead of Spring Security, so its filters can already see the peer ID.
    static final int FILTER_ORDER = Ordered.HIGHEST_PRECEDENCE + 10;

    /**
     * The policy the peer filters ask, built from {@code spiffe.mtls.server.allowed-ids} and
     * {@code spiffe.mtls.server.rules} unless the application defines a {@link SpiffeAuthorizationPolicy} of its own.
     * It reads the properties on every request, so it follows them when they are bound again.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication
    static class Policy {

        @Bean
        @ConditionalOnMissingBean(SpiffeAuthorizationPolicy.class)
        SpiffeRuleAuthorizationPolicy spiffeAuthorizationPolicy(SpiffeProperties properties) {
            SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
            return new SpiffeRuleAuthorizationPolicy(() -> new SpiffeRuleAuthorizationPolicy.Settings(
                    server.getRules().stream().map(rule -> new SpiffeRuleAuthorizationPolicy.Rule(rule.getPaths(),
                            rule.getMethods(), rule.getAllowedIds())).toList(),
                    server.getAllowedIds()));
        }
    }

    /** Fails startup when the server asks for client certificates without verifying them with a SPIFFE bundle. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication
    @ConditionalOnClass(name = "org.springframework.boot.web.server.AbstractConfigurableWebServerFactory")
    static class ClientCertificates {

        @Bean
        SpiffeClientCertificateCheck spiffeClientCertificateCheck(ObjectProvider<SslBundles> bundles) {
            return new SpiffeClientCertificateCheck("server.ssl", bundles);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass({ jakarta.servlet.Filter.class, FilterRegistrationBean.class })
    static class Servlet {

        @Bean
        @ConditionalOnMissingBean(name = "spiffePeerAuthorizationFilter")
        FilterRegistrationBean<SpiffePeerAuthorizationFilter> spiffePeerAuthorizationFilter(SpiffeProperties properties,
                Environment environment, SpiffeAuthorizationPolicy policy,
                ObjectProvider<SpiffePeerDenialListener> denialListeners) {
            SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
            SpiffePeerAuthorizationFilter filter = new SpiffePeerAuthorizationFilter(policy);
            filter.setExcludePaths(excludePaths(server, environment));
            filter.setMode(server.getMode());
            filter.setDenialListeners(denialListeners.orderedStream().toList());
            FilterRegistrationBean<SpiffePeerAuthorizationFilter> registration = new FilterRegistrationBean<>(filter);
            registration.setOrder(FILTER_ORDER);
            return registration;
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
    @ConditionalOnClass(WebFilter.class)
    static class Reactive {

        @Bean
        @Order(FILTER_ORDER)
        @ConditionalOnMissingBean
        SpiffePeerWebFilter spiffePeerWebFilter(SpiffeProperties properties, Environment environment,
                SpiffeAuthorizationPolicy policy, ObjectProvider<SpiffePeerDenialListener> denialListeners) {
            SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
            SpiffePeerWebFilter filter = new SpiffePeerWebFilter(policy);
            filter.setExcludePaths(excludePaths(server, environment));
            filter.setMode(server.getMode());
            filter.setDenialListeners(denialListeners.orderedStream().toList());
            return filter;
        }
    }

    /**
     * The configured exclude paths, or by default everything under the Actuator base path, and the error page
     * ({@code server.error.path}, {@code /error} by default).
     * <p>
     * An Actuator base path of {@code /} adds no pattern: it would exclude the whole application.
     */
    static List<String> excludePaths(SpiffeProperties.Mtls.Server server, Environment environment) {
        if (server.getExcludePaths() != null) {
            return server.getExcludePaths();
        }
        List<String> paths = new ArrayList<>();
        String base = environment.getProperty("management.endpoints.web.base-path", "/actuator").strip();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        if (!base.isEmpty()) {
            paths.add((base.startsWith("/") ? base : "/" + base) + "/**");
        }
        String error = environment.getProperty("server.error.path", "/error").strip();
        paths.add(error.startsWith("/") ? error : "/" + error);
        return paths;
    }
}
