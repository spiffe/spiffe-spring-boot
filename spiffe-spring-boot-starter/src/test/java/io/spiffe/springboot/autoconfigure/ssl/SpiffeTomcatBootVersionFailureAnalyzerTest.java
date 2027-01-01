package io.spiffe.springboot.autoconfigure.ssl;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.boot.web.server.WebServerException;
import org.springframework.context.ApplicationContextException;
import org.springframework.core.io.support.SpringFactoriesLoader;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SpiffeTomcatBootVersionFailureAnalyzer}.
 */
class SpiffeTomcatBootVersionFailureAnalyzerTest {

    @Test
    @DisplayName("the refusal, wrapped in the web server start failure, is explained with the versions to use")
    void analyze() {
        SpiffeTomcatBootVersionException refusal = new SpiffeTomcatBootVersionException("spiffe", "4.0.8");
        Throwable failure = new ApplicationContextException("Unable to start web server",
                new WebServerException("Unable to create Tomcat", refusal));

        FailureAnalysis analysis = new SpiffeTomcatBootVersionFailureAnalyzer().analyze(failure);

        assertThat(analysis.getDescription()).contains("'spiffe'", "Spring Boot 4.0.8", "spiffe.ssl.allowed-ids");
        assertThat(analysis.getAction()).isEqualTo("Use Spring Boot 4.0.9, 4.1.2 or later.");
    }

    @Test
    @DisplayName("the analyzer is registered in spring.factories")
    void registered() {
        assertThat(SpringFactoriesLoader.loadFactoryNames(FailureAnalyzer.class, getClass().getClassLoader()))
                .contains(SpiffeTomcatBootVersionFailureAnalyzer.class.getName());
    }
}
