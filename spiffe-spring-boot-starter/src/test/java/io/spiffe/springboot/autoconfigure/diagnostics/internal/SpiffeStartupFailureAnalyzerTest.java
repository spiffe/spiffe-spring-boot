package io.spiffe.springboot.autoconfigure.diagnostics.internal;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.boot.web.server.WebServerException;
import org.springframework.context.ApplicationContextException;
import org.springframework.core.io.support.SpringFactoriesLoader;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SpiffeStartupFailureAnalyzer}.
 */
class SpiffeStartupFailureAnalyzerTest {

    @Test
    @DisplayName("a refusal wrapped in the web server start failure is reported with its description and action")
    void analyze() {
        SpiffeStartupException refusal = new SpiffeStartupException("short reason", "what and why", "how to fix");
        Throwable failure = new ApplicationContextException("Unable to start web server",
                new WebServerException("Unable to create Tomcat", refusal));

        FailureAnalysis analysis = new SpiffeStartupFailureAnalyzer().analyze(failure);

        assertThat(analysis.getDescription()).isEqualTo("what and why");
        assertThat(analysis.getAction()).isEqualTo("how to fix");
        assertThat(analysis.getCause()).isSameAs(refusal);
        assertThat(refusal).hasMessage("short reason");
    }

    @Test
    @DisplayName("the analyzer is registered in spring.factories")
    void registered() {
        assertThat(SpringFactoriesLoader.loadFactoryNames(FailureAnalyzer.class, getClass().getClassLoader()))
                .contains(SpiffeStartupFailureAnalyzer.class.getName());
    }
}
