package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.web.SpiffePeers;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.jetty.servlet.JettyServletWebServerFactory;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.boot.webmvc.autoconfigure.DispatcherServletRegistrationBean;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.web.server.SecurityWebFiltersOrder;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.WebFilter;
import org.springframework.web.servlet.DispatcherServlet;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The peer filter decides on the path and the method the handler gets, on running servers: {@code /admin/**} and
 * {@code DELETE} are for carol, everything else for bob.
 */
class AuthorizedRequestIntegrationTest {

    private static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    private static final String CAROL = "spiffe://example.org/ns/demo/sa/carol";

    // Spring Security stays on; Jetty stays off, as in MtlsTestApplication.
    private static final String WITH_SECURITY = "spring.autoconfigure.exclude="
            + "org.springframework.boot.jetty.autoconfigure.servlet.JettyServletWebServerAutoConfiguration,"
            + "org.springframework.boot.jetty.autoconfigure.reactive.JettyReactiveWebServerAutoConfiguration";

    private static final List<String> SEEN_BY_SECURITY = new CopyOnWriteArrayList<>();

    private final MtlsClientAccess bob = new MtlsClientAccess(new TestIdentitySource(MtlsTestApplication.PKI, BOB));

    private final MtlsClientAccess carol = new MtlsClientAccess(new TestIdentitySource(MtlsTestApplication.PKI, CAROL));

    enum Server {

        TOMCAT("servlet", "--spring.mvc.servlet.path=/api", Api.class, Console.class),
        JETTY("servlet", "--spring.mvc.servlet.path=/api", Api.class, Console.class, Jetty.class),
        NETTY("reactive", "--spring.webflux.base-path=/api", Api.class);

        private final String type;

        private final String prefix;

        private final List<String> rules;

        private final Class<?>[] configuration;

        Server(String type, String prefix, Class<?>... configuration) {
            this.type = type;
            this.prefix = prefix;
            // Only the servlet path may be part of a rule; the base path of WebFlux is a context path.
            this.rules = List.of("/admin/**");
            this.configuration = configuration;
        }

        private ConfigurableApplicationContext start(String... settings) {
            return start(MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES, null, settings);
        }

        private ConfigurableApplicationContext start(String excludes, Class<?> source, String... settings) {
            List<String> arguments = new ArrayList<>(List.of("--spring.main.web-application-type=" + this.type,
                    "--server.port=0", "--server.ssl.bundle=spiffe", "--server.ssl.client-auth=need",
                    "--" + excludes, "--spiffe.mtls.server.allowed-ids=" + BOB,
                    "--spiffe.mtls.server.rules[0].allowed-ids=" + CAROL));
            arguments.addAll(List.of(settings));
            SpringApplicationBuilder builder = new SpringApplicationBuilder(MtlsTestApplication.class)
                    .sources(this.configuration);
            if (source != null) {
                builder.sources(source);
            }
            return builder.run(arguments.toArray(String[]::new));
        }
    }

    private static String url(ConfigurableApplicationContext context, String path) {
        return "https://localhost:" + context.getEnvironment().getProperty("local.server.port") + path;
    }

    @ParameterizedTest
    @EnumSource
    @DisplayName("a rule matches the path a controller is mapped to, without the application's path prefix")
    void pathPrefix(Server server) throws Exception {
        for (String rule : server.rules) {
            pathPrefix(server, rule);
        }
    }

    private void pathPrefix(Server server, String rule) throws Exception {
        try (ConfigurableApplicationContext context = server.start(server.prefix,
                "--spiffe.mtls.server.rules[0].paths=" + rule)) {
            assertThat(this.carol.get(url(context, "/api/admin/users")).status()).isEqualTo(200);
            assertThat(this.bob.get(url(context, "/api/orders")).status()).isEqualTo(200);
            assertThat(this.carol.get(url(context, "/api/actuator/health")).status()).as("excluded").isEqualTo(200);
            for (String path : List.of("/api/admin/users", "/api/%61dmin/users", "/./api/admin/users",
                    "/x/../api/admin/users", "//api/admin/users")) {
                assertThat(this.bob.get(url(context, path)).status()).as("bob on " + path).isNotEqualTo(200);
            }
        }
    }

    @ParameterizedTest
    @EnumSource(names = { "TOMCAT", "JETTY" })
    @DisplayName("a request that writes the servlet path in another way is refused by the peer filter")
    void servletPathInAnotherForm(Server server) throws Exception {
        try (ConfigurableApplicationContext context = server.start(server.prefix,
                "--spiffe.mtls.server.rules[0].paths=/admin/**")) {
            for (String path : List.of("/%61pi/admin/users", "/api;v=1/admin/users", "/api;/admin/users")) {
                assertThat(this.bob.get(url(context, path)).status()).as("bob on " + path).isEqualTo(400);
                assertThat(this.carol.get(url(context, path)).status()).as("carol on " + path).isEqualTo(400);
            }
        }
    }

    @ParameterizedTest
    @EnumSource(names = { "TOMCAT", "JETTY" })
    @DisplayName("an exclude path is matched with the servlet path, never also without it")
    void excludePathWithServletPath(Server server) throws Exception {
        try (ConfigurableApplicationContext context = server.start(server.prefix,
                "--spiffe.mtls.server.exclude-paths=/api/public/**", "--spiffe.mtls.server.rules[0].paths=/admin/**")) {
            assertThat(this.carol.get(url(context, "/api/public/x")).body()).isEqualTo("public");
            assertThat(this.carol.get(url(context, "/api/api/public/x")).status()).isEqualTo(403);
        }
    }

    @ParameterizedTest
    @EnumSource(names = { "TOMCAT", "JETTY" })
    @DisplayName("the servlet path comes from the DispatcherServlet's registration, not only from the property")
    void ownDispatcherServletRegistration(Server server) throws Exception {
        try (ConfigurableApplicationContext context = server.start(MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES,
                OwnDispatcherServlet.class, "--spiffe.mtls.server.rules[0].paths=/admin/**")) {
            assertThat(this.carol.get(url(context, "/api/admin/users")).body()).isEqualTo("users");
            assertThat(this.bob.get(url(context, "/api/admin/users")).status()).isEqualTo(403);
            assertThat(this.bob.get(url(context, "/api/orders")).body()).isEqualTo("orders");
        }
    }

    @ParameterizedTest
    @EnumSource(names = { "TOMCAT", "NETTY" })
    @DisplayName("with Spring Security, the peer filter decides after _method is applied and before Spring Security")
    void withSpringSecurity(Server server) throws Exception {
        SEEN_BY_SECURITY.clear();
        try (ConfigurableApplicationContext context = server.start(WITH_SECURITY,
                server.type.equals("servlet") ? ServletSecurity.class : ReactiveSecurity.class,
                "--spring.mvc.hiddenmethod.filter.enabled=true", "--spring.webflux.hiddenmethod.filter.enabled=true",
                "--spiffe.mtls.server.rules[0].paths=/orders", "--spiffe.mtls.server.rules[0].methods=DELETE")) {
            String orders = url(context, "/orders");
            assertThat(this.bob.postForm(orders, "_method=DELETE").status()).isEqualTo(403);
            assertThat(SEEN_BY_SECURITY).as("refused before Spring Security").isEmpty();
            assertThat(this.carol.postForm(orders, "_method=DELETE").body()).isEqualTo("deleted");
            assertThat(SEEN_BY_SECURITY).containsExactly("DELETE /orders by " + CAROL);
        }
    }

    @ParameterizedTest
    @EnumSource
    @DisplayName("a rule matches the method after _method has been applied")
    void rewrittenMethod(Server server) throws Exception {
        try (ConfigurableApplicationContext context = server.start("--spring.mvc.hiddenmethod.filter.enabled=true",
                "--spring.webflux.hiddenmethod.filter.enabled=true", "--spiffe.mtls.server.rules[0].paths=/orders",
                "--spiffe.mtls.server.rules[0].methods=DELETE")) {
            String orders = url(context, "/orders");
            assertThat(this.bob.postForm(orders, "a=b").body()).isEqualTo("created");
            assertThat(this.bob.postForm(orders, "_method=DELETE").status()).isEqualTo(403);
            assertThat(this.bob.postForm(orders + "?_method=DELETE", "a=b").body()).isNotEqualTo("deleted");
            assertThat(this.carol.postForm(orders, "_method=DELETE").body()).isEqualTo("deleted");
        }
    }

    @ParameterizedTest
    @EnumSource(names = { "TOMCAT", "JETTY" })
    @DisplayName("the rule for another servlet keeps matching that servlet's whole path")
    void otherServlet(Server server) throws Exception {
        for (String rule : List.of("/*/console/**")) {
            try (ConfigurableApplicationContext context = server.start(server.prefix,
                    "--spiffe.mtls.server.exclude-paths=/api/actuator/**",
                    "--spiffe.mtls.server.rules[0].paths=" + rule)) {
                assertThat(this.carol.get(url(context, "/api/console/login")).body()).isEqualTo("console");
                assertThat(this.bob.get(url(context, "/api/console/login")).status()).as(rule).isEqualTo(403);
                assertThat(this.carol.get(url(context, "/api/actuator/health")).status()).as("excluded").isEqualTo(200);
            }
        }
    }

    @ParameterizedTest
    @EnumSource(names = { "TOMCAT", "JETTY" })
    @DisplayName("a rule path that starts with the servlet path stops startup, as it could be read two ways")
    void servletPathRule(Server server) {
        for (String rule : List.of("/api/**", "/api/admin/**", "/api")) {
            assertThatThrownBy(() -> server.start(server.prefix, "--spiffe.mtls.server.rules[0].paths=" + rule,
                    "--spiffe.mtls.server.rules[1].paths=/admin/**",
                    "--spiffe.mtls.server.rules[1].allowed-ids=" + BOB).close())
                    .as(rule).rootCause().hasMessageContaining("starts with the servlet path /api");
        }
    }

    @ParameterizedTest
    @EnumSource(names = { "TOMCAT", "NETTY" })
    @DisplayName("a rule path without a leading slash stops startup, rather than leave its paths unchecked")
    void relativeRulePath(Server server) {
        assertThatThrownBy(() -> server.start("--spiffe.mtls.server.rules[0].paths=admin/**").close())
                .rootCause().hasMessageContaining("rule path admin/** must start with /");
    }

    @RestController
    static class Api {

        @GetMapping("/admin/users")
        String users() {
            return "users";
        }

        @GetMapping("/orders")
        String orders() {
            return "orders";
        }

        @GetMapping({ "/public/x", "/api/public/x" })
        String open() {
            return "public";
        }

        @PostMapping("/orders")
        String create() {
            return "created";
        }

        @DeleteMapping("/orders")
        String delete() {
            return "deleted";
        }
    }

    /** A servlet that is not Spring MVC's, on a path below Spring MVC's. */
    @Configuration(proxyBeanMethods = false)
    static class Console {

        @Bean
        ServletRegistrationBean<HttpServlet> console() {
            return new ServletRegistrationBean<>(new HttpServlet() {
                @Override
                protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
                    response.getWriter().write("console");
                }
            }, "/api/console/*");
        }
    }

    /** Maps Spring MVC's servlet to /api without spring.mvc.servlet.path. */
    @Configuration(proxyBeanMethods = false)
    static class OwnDispatcherServlet {

        @Bean
        DispatcherServletRegistrationBean dispatcherServletRegistration(DispatcherServlet dispatcherServlet) {
            return new DispatcherServletRegistrationBean(dispatcherServlet, "/api");
        }
    }

    /** Lets every request through, and records the requests Spring Security sees with the caller already known. */
    @Configuration(proxyBeanMethods = false)
    static class ServletSecurity {

        @Bean
        SecurityFilterChain securityFilterChain(HttpSecurity http) {
            Filter recorder = (request, response, chain) -> {
                HttpServletRequest servletRequest = (HttpServletRequest) request;
                if (servletRequest.getDispatcherType() == DispatcherType.REQUEST) {
                    SEEN_BY_SECURITY.add(servletRequest.getMethod() + " " + servletRequest.getRequestURI() + " by "
                            + servletRequest.getAttribute(SpiffePeers.ATTRIBUTE));
                }
                chain.doFilter(request, response);
            };
            return http.csrf(AbstractHttpConfigurer::disable)
                    .authorizeHttpRequests(requests -> requests.anyRequest().permitAll())
                    .addFilterBefore(recorder, AuthorizationFilter.class).build();
        }
    }

    /** The reactive counterpart of {@link ServletSecurity}. */
    @Configuration(proxyBeanMethods = false)
    static class ReactiveSecurity {

        @Bean
        SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {
            WebFilter recorder = (exchange, chain) -> {
                SEEN_BY_SECURITY.add(exchange.getRequest().getMethod().name() + " " + exchange.getRequest().getPath()
                        + " by " + exchange.getAttribute(SpiffePeers.ATTRIBUTE));
                return chain.filter(exchange);
            };
            return http.csrf(ServerHttpSecurity.CsrfSpec::disable)
                    .authorizeExchange(exchanges -> exchanges.anyExchange().permitAll())
                    .addFilterBefore(recorder, SecurityWebFiltersOrder.AUTHORIZATION).build();
        }
    }

    /** Tomcat is on the test classpath too and would win; an application-defined factory selects Jetty. */
    @Configuration(proxyBeanMethods = false)
    static class Jetty {

        @Bean
        JettyServletWebServerFactory jettyServletWebServerFactory() {
            return new JettyServletWebServerFactory();
        }
    }
}
