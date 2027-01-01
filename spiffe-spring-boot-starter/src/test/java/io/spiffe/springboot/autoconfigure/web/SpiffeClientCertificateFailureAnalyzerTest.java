package io.spiffe.springboot.autoconfigure.web;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.boot.web.server.WebServerException;
import org.springframework.core.io.support.SpringFactoriesLoader;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests what a server refused by the client certificate check tells the operator.
 */
class SpiffeClientCertificateFailureAnalyzerTest {

    @Test
    @DisplayName("the refused setting and both fixes are named, for the management server too")
    void analysis() {
        SpiffeClientCertificateException cause = new SpiffeClientCertificateException("management.server.ssl",
                "management.server.ssl.client-auth=need asks for client certificates, but"
                        + " management.server.ssl.bundle=company is not a SPIFFE bundle");

        FailureAnalysis analysis = new SpiffeClientCertificateFailureAnalyzer()
                .analyze(new WebServerException("Unable to start embedded server", cause));

        assertThat(analysis.getDescription()).contains("management.server.ssl.bundle=company is not a SPIFFE bundle");
        assertThat(analysis.getAction()).contains("management.server.ssl.bundle", "spiffe.ssl.bundles.<name>",
                "management.server.ssl.client-auth=none");
        assertThat(SpringFactoriesLoader.loadFactoryNames(FailureAnalyzer.class, getClass().getClassLoader()))
                .contains(SpiffeClientCertificateFailureAnalyzer.class.getName());
    }
}
