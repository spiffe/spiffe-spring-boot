package io.spiffe.springboot.autoconfigure.ssl;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Explains a {@link SpiffeTomcatBootVersionException}: what the Spring Boot version breaks, and which versions fix it.
 */
class SpiffeTomcatBootVersionFailureAnalyzer extends AbstractFailureAnalyzer<SpiffeTomcatBootVersionException> {

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, SpiffeTomcatBootVersionException cause) {
        return new FailureAnalysis("Tomcat cannot serve the SPIFFE SSL bundle '" + cause.bundleName() + "' on"
                + " Spring Boot " + cause.bootVersion() + ". This version replaces Tomcat's TLS configuration on every"
                + " bundle update, which drops the SPIFFE SSL context: around an SVID rotation, a caller that is not on"
                + " spiffe.ssl.allowed-ids could get past the TLS handshake.",
                "Use Spring Boot 4.0.9, 4.1.2 or later.", cause);
    }
}
