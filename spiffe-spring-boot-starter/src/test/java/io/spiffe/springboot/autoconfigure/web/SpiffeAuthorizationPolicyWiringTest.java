package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import io.spiffe.springboot.web.SpiffePeerWebFilter;
import io.spiffe.springboot.web.internal.SpiffeRuleAuthorizationPolicy;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.ReactiveWebApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.webmvc.autoconfigure.DispatcherServletAutoConfiguration;
import org.springframework.context.ApplicationContext;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests which {@link SpiffeAuthorizationPolicy} the web auto-configuration gives the peer filters.
 */
class SpiffeAuthorizationPolicyWiringTest {

    private static final TestPki PKI = TestPki.forTrustDomain("example.org");

    private static final AutoConfigurations AUTO_CONFIGURATIONS = AutoConfigurations
            .of(SpiffeWorkloadApiAutoConfiguration.class, SpiffeWebAutoConfiguration.class);

    private final WebApplicationContextRunner servlet = new WebApplicationContextRunner()
            .withConfiguration(AUTO_CONFIGURATIONS)
            .withBean(SpiffeIdentitySource.class, () -> new TestIdentitySource(PKI, "spiffe://example.org/app"));

    private final ReactiveWebApplicationContextRunner reactive = new ReactiveWebApplicationContextRunner()
            .withConfiguration(AUTO_CONFIGURATIONS)
            .withBean(SpiffeIdentitySource.class, () -> new TestIdentitySource(PKI, "spiffe://example.org/app"));

    @Test
    @DisplayName("the policy is built from the properties, and enforces only when a list or a rule is set")
    void fromProperties() {
        this.servlet.run(context -> assertThat(allowsStranger(context)).isTrue());
        this.servlet.withPropertyValues("spiffe.mtls.server.rules[0].paths=/admin/**",
                "spiffe.mtls.server.rules[0].methods=POST,DELETE",
                "spiffe.mtls.server.rules[0].allowed-ids=spiffe://example.org/ns/ops/*",
                "spiffe.mtls.server.unmatched-requests=allow")
                .run(context -> assertThat(allowsStranger(context)).isFalse());
        this.reactive.withPropertyValues("spiffe.mtls.server.allowed-ids=spiffe://example.org")
                .run(context -> assertThat(allowsStranger(context)).isFalse());
    }

    private static boolean allowsStranger(ApplicationContext context) {
        return context.getBean(SpiffeRuleAuthorizationPolicy.class).authorize(new SpiffeAuthorizationPolicy.Request(
                SpiffeId.parse("spiffe://other.org/x"), "POST", "/admin/1")).allowed();
    }

    @Test
    @DisplayName("a rule path with spring.mvc.servlet.path stops startup and is refused on refresh; WebFlux ignores it")
    void ruleWithServletPath() {
        String[] settings = { "spring.mvc.servlet.path=/api/", "spiffe.mtls.server.allowed-ids=*",
                "spiffe.mtls.server.rules[0].paths=/api/admin/**",
                "spiffe.mtls.server.rules[0].allowed-ids=spiffe://example.org/ns/ops/*" };
        AutoConfigurations mvc = AutoConfigurations.of(DispatcherServletAutoConfiguration.class);
        this.servlet.withConfiguration(mvc).withPropertyValues(settings).run(context -> assertThat(context)
                .getFailure().rootCause().hasMessageContaining("starts with the servlet path /api"));
        this.servlet.withConfiguration(mvc).withPropertyValues(settings)
                .withPropertyValues("spiffe.mtls.server.rules[0].paths=/admin/**").run(context -> {
                    assertThat(allowsStranger(context)).isFalse();
                    SpiffeProperties.Mtls.Server.Rule rule = context.getBean(SpiffeProperties.class).getMtls()
                            .getServer().getRules().get(0);
                    rule.setPaths(List.of("/api/admin/**"));
                    assertThat(allowsStranger(context)).as("the refresh is refused").isFalse();
                    rule.setPaths(List.of("/other/**"));
                    assertThat(allowsStranger(context)).isTrue();
                });
        this.reactive.withConfiguration(mvc).withPropertyValues(settings)
                .run(context -> assertThat(allowsStranger(context)).isTrue());
    }

    @Test
    @DisplayName("an application's policy bean replaces the starter's, in servlet and in reactive applications")
    void applicationPolicy() {
        SpiffeAuthorizationPolicy mine = request -> SpiffeAuthorizationPolicy.Decision.deny("closed");

        this.servlet.withBean(SpiffeAuthorizationPolicy.class, () -> mine).run(context -> {
            assertThat(context).hasSingleBean(SpiffeAuthorizationPolicy.class)
                    .doesNotHaveBean(SpiffeRuleAuthorizationPolicy.class);
            assertThat(context).hasBean("spiffePeerAuthorizationFilter");
        });
        this.reactive.withBean(SpiffeAuthorizationPolicy.class, () -> mine).run(context -> {
            assertThat(context).hasSingleBean(SpiffeAuthorizationPolicy.class)
                    .doesNotHaveBean(SpiffeRuleAuthorizationPolicy.class);
            assertThat(context).hasSingleBean(SpiffePeerWebFilter.class);
        });
    }

    @Test
    @DisplayName("a rule without an allowed ID or without a path fails startup")
    void invalidRule() {
        this.servlet.withPropertyValues("spiffe.mtls.server.rules[0].paths=/admin/**").run(context -> {
            assertThat(context).hasFailed();
            assertThat(NestedExceptionUtils.getMostSpecificCause(context.getStartupFailure()))
                    .hasMessageContaining("at least one allowed SPIFFE ID");
        });
        this.reactive.withPropertyValues("spiffe.mtls.server.rules[0].allowed-ids=spiffe://example.org").run(context -> {
            assertThat(context).hasFailed();
            assertThat(NestedExceptionUtils.getMostSpecificCause(context.getStartupFailure()))
                    .hasMessageContaining("at least one path");
        });
    }

    @Test
    @DisplayName("rules without allowed-ids or unmatched-requests refuse the requests that no rule matches")
    void rulesWithoutFallbackDeny() {
        String[] rule = { "spiffe.mtls.server.rules[0].paths=/admin/**",
                "spiffe.mtls.server.rules[0].allowed-ids=spiffe://example.org/ops" };
        for (var runner : List.of(this.servlet, this.reactive)) {
            runner.withPropertyValues(rule).run(context -> {
                SpiffeRuleAuthorizationPolicy policy = context.getBean(SpiffeRuleAuthorizationPolicy.class);
                assertThat(policy.authorize(new SpiffeAuthorizationPolicy.Request(
                        SpiffeId.parse("spiffe://example.org/app"), "GET", "/catalog")).allowed()).isFalse();
                assertThat(policy.authorize(new SpiffeAuthorizationPolicy.Request(null, "GET", "/catalog"))
                        .allowed()).isFalse();
            });
        }
    }

    @Test
    @DisplayName("SPIFFE authorization means allowed-ids, rules or a policy of the application's own")
    void authorizes() {
        SpiffeProperties properties = new SpiffeProperties();
        SpiffeAuthorizationPolicy own = request -> SpiffeAuthorizationPolicy.Decision.allow();
        SpiffeAuthorizationPolicy starter = new SpiffeRuleAuthorizationPolicy(
                new SpiffeRuleAuthorizationPolicy.Settings(List.of(), List.of(), null));
        assertThat(SpiffeWebAutoConfiguration.authorizes(properties, provider(null)).getAsBoolean()).isFalse();
        assertThat(SpiffeWebAutoConfiguration.authorizes(properties, provider(starter)).getAsBoolean()).isFalse();
        assertThat(SpiffeWebAutoConfiguration.authorizes(properties, provider(own)).getAsBoolean()).isTrue();
        properties.getMtls().getServer().setAllowedIds(List.of("spiffe://example.org/app"));
        assertThat(SpiffeWebAutoConfiguration.authorizes(properties, provider(starter)).getAsBoolean()).isTrue();
    }

    private static ObjectProvider<SpiffeAuthorizationPolicy> provider(SpiffeAuthorizationPolicy policy) {
        StaticListableBeanFactory beans = new StaticListableBeanFactory();
        if (policy != null) {
            beans.addBean("policy", policy);
        }
        return beans.getBeanProvider(SpiffeAuthorizationPolicy.class);
    }

    @Test
    @DisplayName("an application that is not a web application gets no policy")
    void notAWebApplication() {
        new ApplicationContextRunner().withConfiguration(AUTO_CONFIGURATIONS)
                .withBean(SpiffeIdentitySource.class, () -> new TestIdentitySource(PKI, "spiffe://example.org/app"))
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(SpiffeAuthorizationPolicy.class));
    }

    @Test
    @DisplayName("a servlet application without Spring MVC still gets the peer filter, which refuses other callers")
    void servletWithoutSpringMvc() {
        this.servlet.withClassLoader(new FilteredClassLoader(WebMvcConfigurer.class))
                .withPropertyValues("spiffe.mtls.server.allowed-ids=spiffe://example.org/app")
                .run(context -> {
                    assertThat(context).hasNotFailed().hasBean("spiffePeerAuthorizationFilter");
                    Filter filter = context.getBean("spiffePeerAuthorizationFilter", FilterRegistrationBean.class)
                            .getFilter();

                    MockHttpServletResponse refused = new MockHttpServletResponse();
                    MockFilterChain refusedChain = new MockFilterChain();
                    filter.doFilter(requestFrom("spiffe://example.org/other"), refused, refusedChain);
                    assertThat(refused.getStatus()).isEqualTo(403);
                    assertThat(refusedChain.getRequest()).as("the request must not reach the application").isNull();

                    MockHttpServletResponse allowed = new MockHttpServletResponse();
                    MockFilterChain allowedChain = new MockFilterChain();
                    filter.doFilter(requestFrom("spiffe://example.org/app"), allowed, allowedChain);
                    assertThat(allowed.getStatus()).isEqualTo(200);
                    assertThat(allowedChain.getRequest()).isNotNull();
                });
    }

    private static MockHttpServletRequest requestFrom(String spiffeId) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setAttribute("jakarta.servlet.request.X509Certificate", PKI.issue(spiffeId).chain());
        return request;
    }
}
