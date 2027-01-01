package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import io.spiffe.springboot.web.SpiffePeerAuthorizationFilter;
import io.spiffe.springboot.web.SpiffePeerDenialListener;
import io.spiffe.springboot.web.SpiffePeerWebFilter;
import io.spiffe.springboot.web.internal.SpiffeClientCertificateTrust;
import io.spiffe.springboot.web.internal.SpiffeRuleAuthorizationPolicy;
import org.springframework.beans.factory.BeanFactory;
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
import org.springframework.boot.webmvc.autoconfigure.DispatcherServletPath;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.util.ClassUtils;
import org.springframework.web.server.WebFilter;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.stream.Stream;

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
 * {@code spiffe.mtls.server.mode} and {@code spiffe.mtls.server.exclude-paths}, which defaults to the Actuator
 * health endpoints.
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

    // After Spring Boot's filter that applies _method (-10000), so the policy decides on the method the handler gets;
    // ahead of Spring Security (-100), so its filters can already see the peer ID.
    private static final int FILTER_ORDER = -200;

    private static final String DISPATCHER_SERVLET_PATH =
            "org.springframework.boot.webmvc.autoconfigure.DispatcherServletPath";

    /**
     * Whether client certificates may identify SPIFFE callers: shared by the client certificate checks of the main and
     * management servers, the peer filters and the X.509 principal extractor.
     *
     * @return the trust, which a server that asks for client certificates without a SPIFFE bundle turns off
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnWebApplication
    public SpiffeClientCertificateTrust spiffeClientCertificateTrust() {
        return new SpiffeClientCertificateTrust();
    }

    /** Whether incoming requests are authorized by SPIFFE ID, which needs client certificates verified by SPIFFE. */
    static BooleanSupplier authorizes(SpiffeProperties properties, ObjectProvider<SpiffeAuthorizationPolicy> policy) {
        return () -> {
            SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
            SpiffeAuthorizationPolicy own = policy.getIfAvailable();
            return !server.getAllowedIds().isEmpty() || !server.getRules().isEmpty()
                    || (own != null && !(own instanceof SpiffeRuleAuthorizationPolicy));
        };
    }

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
        SpiffeRuleAuthorizationPolicy spiffeAuthorizationPolicy(SpiffeProperties properties, BeanFactory beanFactory) {
            String servletPath = servletPath(beanFactory);
            SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
            return new SpiffeRuleAuthorizationPolicy(() -> new SpiffeRuleAuthorizationPolicy.Settings(
                    server.getRules().stream().map(rule -> new SpiffeRuleAuthorizationPolicy.Rule(rule.getPaths(),
                            rule.getMethods(), rule.getAllowedIds())).toList(),
                    server.getAllowedIds(), server.getUnmatchedRequests(), servletPath));
        }
    }

    /** Fails startup when the server asks for client certificates without verifying them with a SPIFFE bundle. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication
    @ConditionalOnClass(name = "org.springframework.boot.web.server.AbstractConfigurableWebServerFactory")
    static class ClientCertificates {

        @Bean
        SpiffeClientCertificateCheck spiffeClientCertificateCheck(ObjectProvider<SslBundles> bundles,
                SpiffeClientCertificateTrust trust, SpiffeProperties properties,
                ObjectProvider<SpiffeAuthorizationPolicy> policy) {
            return new SpiffeClientCertificateCheck("server.ssl", bundles, true, trust, authorizes(properties, policy));
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass({ jakarta.servlet.Filter.class, FilterRegistrationBean.class })
    static class Servlet {

        @Bean
        @ConditionalOnMissingBean(name = "spiffePeerAuthorizationFilter")
        FilterRegistrationBean<SpiffePeerAuthorizationFilter> spiffePeerAuthorizationFilter(SpiffeProperties properties,
                Environment environment, BeanFactory beanFactory, SpiffeAuthorizationPolicy policy,
                ObjectProvider<SpiffePeerDenialListener> denialListeners, SpiffeClientCertificateTrust trust) {
            List<SpiffePeerDenialListener> listeners = denialListeners.orderedStream().toList();
            PeerFilterRegistration registration = new PeerFilterRegistration(
                    peerFilter(properties, environment, policy, listeners, trust, servletPath(beanFactory)),
                    peerFilter(properties, environment, policy, listeners, trust, ""));
            registration.setOrder(FILTER_ORDER);
            return registration;
        }

        private static SpiffePeerAuthorizationFilter peerFilter(SpiffeProperties properties, Environment environment,
                SpiffeAuthorizationPolicy policy, List<SpiffePeerDenialListener> listeners,
                SpiffeClientCertificateTrust trust, String servletPath) {
            SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
            SpiffePeerAuthorizationFilter filter = new SpiffePeerAuthorizationFilter(policy);
            filter.setClientCertificatesTrusted(trust);
            filter.setServletPath(servletPath);
            // Exclude paths are matched with the servlet path, in one form only, so a pattern never covers two URLs.
            filter.setExcludePaths(excludePaths(server, environment, servletPath));
            filter.setMode(server.getMode());
            filter.setDenialListeners(listeners);
            return filter;
        }
    }

    /** The starter's peer filter, with a twin for a management server on its own port, whose servlet path is empty. */
    static final class PeerFilterRegistration extends FilterRegistrationBean<SpiffePeerAuthorizationFilter> {

        private final SpiffePeerAuthorizationFilter managementFilter;

        PeerFilterRegistration(SpiffePeerAuthorizationFilter filter, SpiffePeerAuthorizationFilter managementFilter) {
            super(filter);
            this.managementFilter = managementFilter;
        }

        SpiffePeerAuthorizationFilter managementFilter() {
            return this.managementFilter;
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
                SpiffeAuthorizationPolicy policy, ObjectProvider<SpiffePeerDenialListener> denialListeners,
                SpiffeClientCertificateTrust trust) {
            SpiffeProperties.Mtls.Server server = properties.getMtls().getServer();
            SpiffePeerWebFilter filter = new SpiffePeerWebFilter(policy);
            filter.setClientCertificatesTrusted(trust);
            filter.setExcludePaths(excludePaths(server, environment, ""));
            filter.setMode(server.getMode());
            filter.setDenialListeners(denialListeners.orderedStream().toList());
            return filter;
        }
    }

    /**
     * The configured exclude paths, or by default the Actuator health endpoints, below Spring MVC's servlet path.
     * <p>
     * They follow {@code management.endpoints.web.base-path} and {@code management.endpoints.web.path-mapping.health},
     * and add {@code /livez} and {@code /readyz} when
     * {@code management.endpoint.health.probes.add-additional-paths=true}.
     */
    static List<String> excludePaths(SpiffeProperties.Mtls.Server server, Environment environment,
            String servletPath) {
        if (server.getExcludePaths() != null) {
            return server.getExcludePaths();
        }
        String health = trimSlashes(environment.getProperty("management.endpoints.web.path-mapping.health", "health"));
        String base = trimSlashes(environment.getProperty("management.endpoints.web.base-path", "/actuator"));
        List<String> paths = new ArrayList<>();
        paths.add(servletPath + (base.isEmpty() ? "" : "/" + base) + "/" + (health.isEmpty() ? "health" : health)
                + "/**");
        if (environment.getProperty("management.endpoint.health.probes.add-additional-paths", Boolean.class, false)) {
            paths.add(servletPath + "/livez");
            paths.add(servletPath + "/readyz");
        }
        return paths;
    }

    private static String trimSlashes(String value) {
        String trimmed = value.strip();
        while (trimmed.startsWith("/")) {
            trimmed = trimmed.substring(1);
        }
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    /** The prefix of Spring MVC's {@code DispatcherServlet}, empty without Spring MVC or in a reactive application. */
    private static String servletPath(BeanFactory beanFactory) {
        return ClassUtils.isPresent(DISPATCHER_SERVLET_PATH, SpiffeWebAutoConfiguration.class.getClassLoader())
                ? MvcServletPath.prefix(beanFactory) : "";
    }

    /**
     * Adds each rule path that starts with Spring MVC's servlet path a second time without it, as the policy sees it:
     * {@code /api/admin/**} and {@code /admin/**} cover the controller at {@code /admin} under {@code /api}.
     */
    private static final class MvcServletPath {

        static String prefix(BeanFactory beanFactory) {
            // More than one DispatcherServletPath fails startup, as it does for Spring Boot's error pages.
            DispatcherServletPath path = beanFactory.getBeanProvider(DispatcherServletPath.class).getIfAvailable();
            return (path != null) ? path.getPrefix() : "";
        }
    }
}
