package io.spiffe.springboot.autoconfigure.web;

/**
 * Thrown at startup when a server asks for client certificates without verifying them with a SPIFFE bundle.
 */
class SpiffeClientCertificateException extends IllegalStateException {

    private static final long serialVersionUID = 1L;

    private final String prefix;

    SpiffeClientCertificateException(String prefix, String message) {
        super(message);
        this.prefix = prefix;
    }

    /** The properties of the server, {@code server.ssl} or {@code management.server.ssl}. */
    String prefix() {
        return this.prefix;
    }
}
