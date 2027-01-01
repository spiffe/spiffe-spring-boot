package io.spiffe.springboot.autoconfigure.web;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Explains a {@link SpiffeClientCertificateException}: which server setting is refused, and how to fix it.
 */
class SpiffeClientCertificateFailureAnalyzer extends AbstractFailureAnalyzer<SpiffeClientCertificateException> {

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, SpiffeClientCertificateException cause) {
        String prefix = cause.prefix();
        return new FailureAnalysis(cause.getMessage() + ". The SPIFFE starter trusts the SPIFFE ID of every client"
                + " certificate the server accepts, so a trust store with other CAs would let their certificates claim"
                + " any SPIFFE ID.",
                "Set " + prefix + ".bundle (and every " + prefix + ".server-name-bundles entry) to spiffe or to a"
                + " spiffe.ssl.bundles.<name> bundle, or set " + prefix + ".client-auth=none if this server does not"
                + " need client certificates.", cause);
    }
}
