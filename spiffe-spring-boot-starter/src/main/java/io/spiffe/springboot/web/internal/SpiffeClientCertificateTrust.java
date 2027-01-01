package io.spiffe.springboot.web.internal;

import java.util.function.BooleanSupplier;

/**
 * Whether client certificates may identify SPIFFE callers in this application.
 * <p>
 * True until a server asks for client certificates without verifying them with a SPIFFE bundle, such as a server that
 * accepts a company CA for incoming calls; from then on it stays false, and the peer filters and the starter's X.509
 * principal extractor identify no caller from a client certificate.
 */
public final class SpiffeClientCertificateTrust implements BooleanSupplier {

    private volatile boolean trusted = true;

    /**
     * Returns whether client certificates may identify SPIFFE callers.
     *
     * @return {@code true} until {@link #distrust()} is called
     */
    @Override
    public boolean getAsBoolean() {
        return this.trusted;
    }

    /**
     * Stops client certificates from identifying SPIFFE callers, for good.
     */
    public void distrust() {
        this.trusted = false;
    }
}
