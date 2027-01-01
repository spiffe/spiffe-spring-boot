package io.spiffe.springboot.autoconfigure.it;

import io.spiffe.provider.SpiffeKeyManager;
import io.spiffe.provider.SpiffeTrustManager;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.security.SpiffeHttpConfigurer;
import io.spiffe.springboot.security.SpiffeServerHttpSecurity;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import io.spiffe.springboot.web.SpiffePeerAuthorizationFilter;
import io.spiffe.springboot.web.SpiffePeerWebFilter;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.svid.x509svid.X509Svid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.Principal;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * A client certificate identifies a SPIFFE caller only if the bundle of its own trust domain verifies its chain, so a
 * server may also trust another CA, whose certificates could otherwise claim any SPIFFE ID.
 */
@ExtendWith(OutputCaptureExtension.class)
class ClientCertificateCheckIntegrationTest {

    private static final String BOB = AbstractMtlsServerTest.BOB;

    private static final TestPki HOME = MtlsTestApplication.PKI;

    /** A CA the server's own TLS configuration trusts; its name is the one an attacker would pick. */
    private static final TestPki COMPANY = TestPki.forTrustDomain("example.org");

    // With a DNS SAN, so Jetty's SNI host check accepts it.
    private static final TestPki.Issued COMPANY_SERVER = COMPANY.issueWithDnsSan(MtlsTestApplication.SERVER_ID,
            "localhost");

    private static final List<String> COMPANY_BUNDLE = List.of(
            "--spring.ssl.bundle.pem.company.keystore.certificate=" + COMPANY_SERVER.chainPem(),
            "--spring.ssl.bundle.pem.company.keystore.private-key=" + COMPANY_SERVER.keyPem(),
            "--spring.ssl.bundle.pem.company.truststore.certificate=" + COMPANY.caPem() + HOME.caPem());

    @ParameterizedTest(name = "{0} {1}")
    @CsvSource({ "tomcat, want", "tomcat, need", "jetty, want", "netty, want", "netty, need" })
    @DisplayName("on a bundle that also trusts another CA, only an SVID its trust domain verifies identifies a caller")
    void otherServerBundle(String server, String clientAuth) throws Exception {
        try (ConfigurableApplicationContext context = run(server, with(COMPANY_BUNDLE, "--server.ssl.bundle=company",
                "--server.ssl.client-auth=" + clientAuth))) {
            assertThat(get(context, client(COMPANY.issue(BOB), COMPANY), "/hello")).startsWith("401");
            assertThat(get(context, client(HOME.issue(BOB), COMPANY), "/hello")).isEqualTo("200 " + BOB);
            assertThat(get(context, client(COMPANY.issue(BOB), COMPANY), "/actuator-like/ping"))
                    .isEqualTo("200 pong");
        }
    }

    @ParameterizedTest(name = "{0} {1}")
    @CsvSource({ "tomcat, spiffe.mtls.server.allowed-ids=" + BOB,
            "jetty, spiffe.mtls.server.rules[0].paths=/hello",
            "netty, spiffe.mtls.server.allowed-ids=" + BOB })
    @DisplayName("on a bundle that also trusts another CA, SPIFFE authorization refuses that CA's forged SPIFFE IDs")
    void otherServerBundleWithAuthorization(String server, String authorization) throws Exception {
        List<String> arguments = with(COMPANY_BUNDLE, "--server.ssl.bundle=company", "--server.ssl.client-auth=want",
                "--" + authorization);
        if (authorization.contains(".rules[0]")) {
            arguments.add("--spiffe.mtls.server.rules[0].allowed-ids=" + BOB);
        }
        try (ConfigurableApplicationContext context = run(server, arguments)) {
            assertThat(get(context, client(COMPANY.issue(BOB), COMPANY), "/hello")).startsWith("401");
            assertThat(get(context, client(HOME.issue(BOB), COMPANY), "/hello")).isEqualTo("200 " + BOB);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "tomcat", "jetty", "netty" })
    @DisplayName("a peer filter the application defines verifies chains too, so another CA cannot forge a SPIFFE ID")
    void applicationFilter(String server) throws Exception {
        List<String> arguments = with(COMPANY_BUNDLE, "--server.ssl.bundle=company", "--server.ssl.client-auth=want",
                "--server.port=0", "--spring.main.web-application-type=" + (server.equals("netty") ? "reactive"
                        : "servlet"), "--" + ManagementPortMtlsIntegrationTest.excludes(server));
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class,
                ApplicationFilter.class).run(arguments.toArray(String[]::new))) {
            assertThat(context.containsBean(server.equals("netty") ? "applicationPeerFilter"
                    : "spiffePeerAuthorizationFilter")).isTrue();
            assertThat(context.getBeansOfType(SpiffePeerWebFilter.class)).hasSizeLessThanOrEqualTo(1);
            assertThat(get(context, client(COMPANY.issue(BOB), COMPANY), "/hello")).startsWith("401");
            assertThat(get(context, client(HOME.issue(BOB), COMPANY), "/hello")).isEqualTo("200 " + BOB);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "tomcat", "jetty", "netty" })
    @DisplayName("key material set directly in server.ssl is treated as another CA's bundle")
    void noBundle(String server) throws Exception {
        try (ConfigurableApplicationContext context = run(server, List.of(
                "--server.ssl.certificate=" + COMPANY_SERVER.chainPem(),
                "--server.ssl.certificate-private-key=" + COMPANY_SERVER.keyPem(),
                "--server.ssl.trust-certificate=" + COMPANY.caPem(), "--server.ssl.client-auth=want"))) {
            assertThat(get(context, client(COMPANY.issue(BOB), COMPANY), "/hello")).startsWith("401");
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "tomcat", "netty" })
    @DisplayName("a server that mixes SPIFFE and other bundles and asks for client certificates stops startup")
    void otherServerNameBundle(String server) {
        for (String main : List.of("spiffe", "company")) {
            String other = main.equals("spiffe") ? "company" : "spiffe";
            assertThatThrownBy(() -> run(server, with(COMPANY_BUNDLE, "--server.ssl.bundle=" + main,
                    "--server.ssl.server-name-bundles[0].server-name=legacy.example.org",
                    "--server.ssl.server-name-bundles[0].bundle=" + other, "--server.ssl.client-auth=want")).close())
                    .as(main).rootCause().hasMessageContaining("server.ssl.client-auth=want asks for client"
                            + " certificates on a server that mixes SPIFFE bundles");
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "tomcat", "netty" })
    @DisplayName("without client-auth, a server that mixes SPIFFE and other bundles keeps none, with a warning")
    void otherServerNameBundleWithoutClientAuth(String server, CapturedOutput output) throws Exception {
        for (String main : List.of("spiffe", "company")) {
            String other = main.equals("spiffe") ? "company" : "spiffe";
            try (ConfigurableApplicationContext context = run(server, with(COMPANY_BUNDLE,
                    "--server.ssl.bundle=" + main, "--server.ssl.server-name-bundles[0].server-name=legacy.example.org",
                    "--server.ssl.server-name-bundles[0].bundle=" + other))) {
                assertThat(get(context, client(null, main.equals("spiffe") ? HOME : COMPANY), "/actuator-like/ping"))
                        .isEqualTo("200 pong");
            }
        }
        assertThat(output.toString().split("server.ssl.client-auth is not set on a server that mixes SPIFFE bundles",
                -1)).hasSize(3);
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "tomcat, servlet", "jetty, servlet", "netty, reactive" })
    @DisplayName("a management port on a bundle that also trusts another CA refuses that CA's forged SPIFFE IDs")
    void otherManagementBundle(String server, String type) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class).run(
                with(COMPANY_BUNDLE, "--spring.main.web-application-type=" + type, "--server.port=0",
                        "--management.server.port=0", "--management.server.ssl.bundle=company",
                        "--management.server.ssl.client-auth=want", "--management.endpoints.web.exposure.include=*",
                        "--spiffe.mtls.server.allowed-ids=" + BOB,
                        "--" + ManagementPortMtlsIntegrationTest.excludes(server)).toArray(String[]::new))) {
            String env = "https://localhost:" + context.getEnvironment().getProperty("local.management.port")
                    + "/actuator/env";
            assertThat(client(COMPANY.issue(BOB), COMPANY).send(HttpRequest.newBuilder(URI.create(env)).build(),
                    HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(401);
            assertThat(client(HOME.issue(BOB), COMPANY).send(HttpRequest.newBuilder(URI.create(env)).build(),
                    HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(200);
        }
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "tomcat, 403", "netty, 401" })
    @DisplayName("on a bundle that also trusts another CA, Spring Security's SPIFFE X.509 refuses forged SPIFFE IDs")
    void springSecurityOnOtherBundle(String server, String refused) throws Exception {
        List<String> arguments = with(COMPANY_BUNDLE, "--server.port=0", "--server.ssl.bundle=company",
                "--server.ssl.client-auth=want",
                "--spring.main.web-application-type=" + (server.equals("netty") ? "reactive" : "servlet"));
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(SecurityApplication.class)
                .run(arguments.toArray(String[]::new))) {
            assertThat(get(context, client(COMPANY.issue(BOB), COMPANY), "/whoami")).startsWith(refused);
            assertThat(get(context, client(HOME.issue(BOB), COMPANY), "/whoami")).isEqualTo("200 " + BOB);
            assertThat(get(context, client(COMPANY.issue(BOB), COMPANY), "/open")).as("unauthenticated, not refused")
                    .isEqualTo("200 open");
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "tomcat", "jetty", "netty" })
    @DisplayName("a named SPIFFE bundle with client-auth=need starts and identifies the caller")
    void namedSpiffeBundle(String server) throws Exception {
        try (ConfigurableApplicationContext context = run(server, List.of("--server.ssl.bundle=mesh",
                "--spiffe.ssl.bundles.mesh.allowed-ids=" + BOB, "--server.ssl.client-auth=need"))) {
            assertThat(get(context, client(HOME.issue(BOB), HOME), "/hello")).isEqualTo("200 " + BOB);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "tomcat", "netty" })
    @DisplayName("client-auth=none with a bundle that is not a SPIFFE bundle starts: no client certificate is read")
    void noClientAuth(String server) throws Exception {
        try (ConfigurableApplicationContext context = run(server, with(COMPANY_BUNDLE, "--server.ssl.bundle=company",
                "--server.ssl.client-auth=none"))) {
            assertThat(get(context, client(null, COMPANY), "/actuator-like/ping")).isEqualTo("200 pong");
        }
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "tomcat, 403", "netty, 401" })
    @DisplayName("with spiffe.enabled=false, Spring Security's SPIFFE X.509 authenticates nobody, forged or not")
    void springSecurityWithoutTheStarter(String server, String refused) throws Exception {
        List<String> arguments = with(COMPANY_BUNDLE, "--server.port=0", "--spiffe.enabled=false",
                "--server.ssl.bundle=company", "--server.ssl.client-auth=want",
                "--spring.main.web-application-type=" + (server.equals("netty") ? "reactive" : "servlet"));
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(SecurityApplication.class)
                .run(arguments.toArray(String[]::new))) {
            assertThat(get(context, client(COMPANY.issue(BOB), COMPANY), "/whoami")).startsWith(refused);
            assertThat(get(context, client(HOME.issue(BOB), COMPANY), "/whoami")).startsWith(refused);
            assertThat(get(context, client(HOME.issue(BOB), COMPANY), "/open")).as("unauthenticated, not refused")
                    .isEqualTo("200 open");
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "servlet", "reactive" })
    @DisplayName("on a separate management port, Spring Security still sees the caller the peer filter records")
    void springSecurityOnTheManagementPort(String type) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(SecurityApplication.class).run(
                "--spring.main.web-application-type=" + type, "--server.port=0", "--management.server.port=0",
                "--management.server.ssl.bundle=spiffe", "--management.server.ssl.client-auth=need")) {
            String url = "https://localhost:" + context.getEnvironment().getProperty("local.management.port")
                    + "/actuator/health";
            HttpResponse<String> response = client(HOME.issue(BOB), HOME).send(
                    HttpRequest.newBuilder(URI.create(url)).build(), HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(200);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "tomcat", "jetty", "netty" })
    @DisplayName("with a SPIFFE bundle and no client-auth, the main server needs a client certificate")
    void needByDefault(String server) throws Exception {
        try (ConfigurableApplicationContext context = run(server, List.of("--server.ssl.bundle=spiffe",
                "--spiffe.ssl.allowed-ids=" + BOB + "," + AbstractMtlsServerTest.CAROL,
                "--spiffe.mtls.server.allowed-ids=" + BOB))) {
            assertThatThrownBy(() -> get(context, client(null, HOME), "/actuator-like/ping"))
                    .isInstanceOf(IOException.class);
            assertThatThrownBy(() -> get(context, client(HOME.issue(AbstractMtlsServerTest.DAVE), HOME), "/hello"))
                    .isInstanceOf(IOException.class);
            assertThat(get(context, client(HOME.issue(AbstractMtlsServerTest.CAROL), HOME), "/hello"))
                    .startsWith("403");
            assertThat(get(context, client(HOME.issue(BOB), HOME), "/hello")).isEqualTo("200 " + BOB);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "tomcat", "jetty", "netty" })
    @DisplayName("client-auth=want set explicitly still lets a caller without a client certificate through")
    void explicitWant(String server) throws Exception {
        try (ConfigurableApplicationContext context = run(server, List.of("--server.ssl.bundle=spiffe",
                "--server.ssl.client-auth=want"))) {
            assertThat(get(context, client(null, HOME), "/actuator-like/ping")).isEqualTo("200 pong");
            assertThat(get(context, client(HOME.issue(BOB), HOME), "/hello")).isEqualTo("200 " + BOB);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = { "tomcat", "netty" })
    @DisplayName("without client-auth, a bundle that is not a SPIFFE bundle keeps Spring Boot's default: none")
    void otherBundleKeepsBootDefault(String server) throws Exception {
        try (ConfigurableApplicationContext context = run(server, with(COMPANY_BUNDLE,
                "--server.ssl.bundle=company"))) {
            assertThat(get(context, client(null, COMPANY), "/actuator-like/ping")).isEqualTo("200 pong");
        }
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({ "tomcat, servlet", "jetty, servlet", "netty, reactive" })
    @DisplayName("the need default stays off the management port, so probes without a certificate reach health")
    void managementPortKeepsBootDefault(String server, String type) throws Exception {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(MtlsTestApplication.class).run(
                "--spring.main.web-application-type=" + type, "--server.port=0", "--server.ssl.bundle=spiffe",
                "--management.server.port=0", "--management.server.ssl.bundle=spiffe",
                "--" + ManagementPortMtlsIntegrationTest.excludes(server))) {
            String url = "https://localhost:" + context.getEnvironment().getProperty("local.management.port")
                    + "/actuator/health";
            HttpResponse<String> response = client(null, HOME).send(HttpRequest.newBuilder(URI.create(url)).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(200);
            assertThatThrownBy(() -> get(context, client(null, HOME), "/actuator-like/ping"))
                    .isInstanceOf(IOException.class);
        }
    }

    private static List<String> with(List<String> base, String... more) {
        List<String> arguments = new ArrayList<>(base);
        arguments.addAll(List.of(more));
        return arguments;
    }

    private static ConfigurableApplicationContext run(String server, List<String> tls) {
        List<String> arguments = with(tls, "--server.port=0",
                "--spring.main.web-application-type=" + (server.equals("netty") ? "reactive" : "servlet"),
                "--" + ManagementPortMtlsIntegrationTest.excludes(server));
        return new SpringApplicationBuilder(MtlsTestApplication.class).run(arguments.toArray(String[]::new));
    }

    private static String get(ConfigurableApplicationContext context, HttpClient client, String path)
            throws Exception {
        HttpResponse<String> response = client.send(HttpRequest.newBuilder(URI.create("https://localhost:"
                + context.getEnvironment().getProperty("local.server.port") + path)).build(),
                HttpResponse.BodyHandlers.ofString());
        return response.statusCode() + " " + response.body();
    }

    private static HttpClient client(TestPki.Issued caller, TestPki serverCa) throws Exception {
        X509Svid svid = (caller != null) ? caller.toX509Svid() : null;
        SSLContext context = SSLContext.getInstance("TLS");
        context.init((svid != null) ? new KeyManager[] { new SpiffeKeyManager(() -> svid) } : null, new TrustManager[] {
                new SpiffeTrustManager(serverCa.snapshot(BOB).bundles(), SpiffeIdMatcher.any()) }, null);
        return HttpClient.newBuilder().sslContext(context).version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(5)).build();
    }

    /** A peer filter of the application's own, in place of the starter's. */
    @Configuration(proxyBeanMethods = false)
    static class ApplicationFilter {

        @Bean
        @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
        FilterRegistrationBean<SpiffePeerAuthorizationFilter> spiffePeerAuthorizationFilter(
                SpiffeIdentitySource identitySource) {
            return new FilterRegistrationBean<>(new SpiffePeerAuthorizationFilter(
                    SpiffeAuthorizationPolicy.allowing(SpiffeIdMatcher.any()), identitySource));
        }

        @Bean
        @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
        SpiffePeerWebFilter applicationPeerFilter(SpiffeIdentitySource identitySource) {
            return new SpiffePeerWebFilter(SpiffeAuthorizationPolicy.allowing(SpiffeIdMatcher.any()), identitySource);
        }
    }

    /** Spring Security with the starter's SPIFFE X.509 authentication applied by hand. */
    @SpringBootConfiguration
    @EnableAutoConfiguration(excludeName = {
            "org.springframework.boot.jetty.autoconfigure.servlet.JettyServletWebServerAutoConfiguration",
            "org.springframework.boot.jetty.autoconfigure.reactive.JettyReactiveWebServerAutoConfiguration",
            "org.springframework.boot.tomcat.autoconfigure.reactive.TomcatReactiveWebServerAutoConfiguration",
            "org.springframework.boot.jetty.autoconfigure.actuate.web.server."
                    + "JettyServletManagementContextAutoConfiguration",
            "org.springframework.boot.jetty.autoconfigure.actuate.web.server."
                    + "JettyReactiveManagementContextAutoConfiguration",
            "org.springframework.boot.tomcat.autoconfigure.actuate.web.server."
                    + "TomcatReactiveManagementContextAutoConfiguration" })
    static class SecurityApplication {

        @Bean(destroyMethod = "close")
        TestIdentitySource spiffeIdentitySource() {
            return new TestIdentitySource(HOME, MtlsTestApplication.SERVER_ID);
        }

        @Configuration(proxyBeanMethods = false)
        @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
        static class Servlet {

            @Bean
            SecurityFilterChain security(HttpSecurity http) {
                return http.with(SpiffeHttpConfigurer.spiffe(), Customizer.withDefaults())
                        .authorizeHttpRequests(requests -> requests.requestMatchers("/open").permitAll()
                                .anyRequest().authenticated()).build();
            }
        }

        @Configuration(proxyBeanMethods = false)
        @EnableWebFluxSecurity
        @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
        static class Reactive {

            @Bean
            SecurityWebFilterChain security(ServerHttpSecurity http) {
                return http.x509(SpiffeServerHttpSecurity.spiffeX509())
                        .authorizeExchange(exchanges -> exchanges.pathMatchers("/open").permitAll()
                                .anyExchange().authenticated()).build();
            }
        }

        @RestController
        static class Api {

            @GetMapping("/whoami")
            String whoami(Principal principal) {
                return principal.getName();
            }

            @GetMapping("/open")
            String open() {
                return "open";
            }
        }
    }
}
