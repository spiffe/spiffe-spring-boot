package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.springboot.autoconfigure.MtlsClientAccess;
import io.spiffe.springboot.test.TestIdentitySource;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.jetty.servlet.JettyServletWebServerFactory;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The peer filter decides on the path and the method the handler gets, on running servers: {@code /admin/**} and
 * {@code DELETE} are for carol, everything else for bob.
 */
class AuthorizedRequestIntegrationTest {

    private static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    private static final String CAROL = "spiffe://example.org/ns/demo/sa/carol";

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
            this.rules = type.equals("servlet") ? List.of("/admin/**", "/api/admin/**") : List.of("/admin/**");
            this.configuration = configuration;
        }

        private ConfigurableApplicationContext start(String... settings) {
            List<String> arguments = new ArrayList<>(List.of("--spring.main.web-application-type=" + this.type,
                    "--server.port=0", "--server.ssl.bundle=spiffe", "--server.ssl.client-auth=need",
                    "--" + MtlsTestApplication.AUTO_CONFIGURATION_EXCLUDES,
                    "--spiffe.mtls.server.allowed-ids=" + BOB,
                    "--spiffe.mtls.server.rules[0].allowed-ids=" + CAROL));
            arguments.addAll(List.of(settings));
            return new SpringApplicationBuilder(MtlsTestApplication.class).sources(this.configuration)
                    .run(arguments.toArray(String[]::new));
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
                "--spiffe.mtls.server.exclude-paths=/actuator/**", "--spiffe.mtls.server.rules[0].paths=" + rule)) {
            assertThat(this.carol.get(url(context, "/api/admin/users")).status()).isEqualTo(200);
            assertThat(this.bob.get(url(context, "/api/orders")).status()).isEqualTo(200);
            assertThat(this.carol.get(url(context, "/api/actuator/health")).status()).as("excluded").isEqualTo(200);
            for (String path : List.of("/api/admin/users", "/%61pi/admin/users", "/api;v=1/admin/users",
                    "/api/%61dmin/users", "/./api/admin/users", "/x/../api/admin/users", "//api/admin/users")) {
                assertThat(this.bob.get(url(context, path)).status()).as("bob on " + path).isNotEqualTo(200);
            }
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
        for (String rule : List.of("/api/console/**", "/*/console/**")) {
            try (ConfigurableApplicationContext context = server.start(server.prefix,
                    "--spiffe.mtls.server.exclude-paths=/api/actuator/**",
                    "--spiffe.mtls.server.rules[0].paths=" + rule)) {
                assertThat(this.carol.get(url(context, "/api/console/login")).body()).isEqualTo("console");
                assertThat(this.bob.get(url(context, "/api/console/login")).status()).as(rule).isEqualTo(403);
                assertThat(this.carol.get(url(context, "/api/actuator/health")).status()).as("excluded").isEqualTo(200);
            }
        }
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

    /** Tomcat is on the test classpath too and would win; an application-defined factory selects Jetty. */
    @Configuration(proxyBeanMethods = false)
    static class Jetty {

        @Bean
        JettyServletWebServerFactory jettyServletWebServerFactory() {
            return new JettyServletWebServerFactory();
        }
    }
}
