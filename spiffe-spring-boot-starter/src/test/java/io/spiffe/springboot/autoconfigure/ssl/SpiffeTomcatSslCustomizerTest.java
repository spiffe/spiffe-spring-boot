package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.ssl.SpiffeSslBundle;
import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.ssl.DefaultSslBundleRegistry;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.Ssl;
import org.springframework.boot.web.server.WebServer;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests for {@link SpiffeTomcatSslCustomizer}: the Spring Boot versions it refuses.
 */
class SpiffeTomcatSslCustomizerTest {

    private final TestIdentitySource source = new TestIdentitySource(TestPki.forTrustDomain("example.org"),
            "spiffe://example.org/app");

    private final SslBundle spiffe = new SpiffeSslBundle(this.source, SpiffeIdMatcher.any(), this.source.snapshot());

    // Any bundle that is not the starter's own type, as one from spring.ssl.bundle.
    private final SslBundle other = SslBundle.of(this.spiffe.getStores());

    @ParameterizedTest
    @ValueSource(strings = { "4.0.0", "4.0.8", "4.1.0", "4.1.1", "4.1.0-RC1", "4.0.8-SNAPSHOT", "4.1.1.vendor-1" })
    @DisplayName("a Spring Boot version that drops the SPIFFE SSL context on rotation fails startup")
    void refusesVersion(String version) {
        assertThatThrownBy(() -> start(version, this.spiffe, false)).hasStackTraceContaining("4.0.9, 4.1.2 or later");
        assertThatThrownBy(() -> start(version, this.spiffe, true)).as("server-name bundle")
                .hasStackTraceContaining("4.0.9, 4.1.2 or later");
        assertThatCode(() -> start(version, this.other, false)).as("not a SPIFFE bundle").doesNotThrowAnyException();
    }

    @ParameterizedTest
    @ValueSource(strings = { "4.0.9", "4.0.10", "4.1.2", "4.1.10", "4.2.0", "4.10.0", "5.0.0" })
    @DisplayName("later Spring Boot versions are accepted")
    void acceptsVersion(String version) {
        assertThatCode(() -> start(version, this.spiffe, false)).doesNotThrowAnyException();
        assertThatCode(() -> start(version, this.spiffe, true)).doesNotThrowAnyException();
    }

    private void start(String bootVersion, SslBundle bundle, boolean forServerName) {
        DefaultSslBundleRegistry registry = new DefaultSslBundleRegistry("tested", bundle);
        registry.registerBundle("other", this.other);
        Ssl ssl = new Ssl();
        ssl.setBundle(forServerName ? "other" : "tested");
        if (forServerName) {
            ssl.setServerNameBundles(List.of(new Ssl.ServerNameSslBundle("api.example.org", "tested")));
        }
        TomcatServletWebServerFactory factory = new TomcatServletWebServerFactory(0);
        factory.setSsl(ssl);
        factory.setSslBundles(registry);
        new SpiffeTomcatSslCustomizer(registry, bootVersion).customize(factory);
        WebServer server = factory.getWebServer();
        try {
            server.start();
        } finally {
            server.destroy();
        }
    }
}
