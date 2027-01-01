package io.spiffe.springboot.security;

import io.spiffe.springboot.core.tls.SpiffeCertificates;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.web.authentication.preauth.x509.X509PrincipalExtractor;

import java.security.cert.X509Certificate;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/**
 * Makes the SPIFFE ID in the URI SAN the principal name, for http.x509(x -> x.x509PrincipalExtractor(...)).
 * <p>
 * The principal is the string form of the SPIFFE ID read from the client certificate's single {@code spiffe://} URI
 * SAN. A certificate that does not carry exactly one valid {@code spiffe://} URI SAN is rejected with a
 * {@link BadCredentialsException}. This extractor does not verify the certificate chain: that is left to the TLS
 * layer. The starter's bean refuses every certificate once a server asks for client certificates without verifying
 * them with a SPIFFE bundle; an instance created by hand has no such check, so use {@link SpiffeHttpConfigurer} or
 * {@link SpiffeServerHttpSecurity} instead, which authenticate only callers the starter's peer filter recorded.
 */
public final class SpiffeIdX509PrincipalExtractor implements X509PrincipalExtractor {

    private final BooleanSupplier trusted;

    /**
     * Creates an extractor that reads the SPIFFE ID of every certificate it is given.
     */
    public SpiffeIdX509PrincipalExtractor() {
        this(() -> true);
    }

    /**
     * Creates an extractor that reads SPIFFE IDs only while client certificates are trusted to identify callers.
     *
     * @param trusted whether client certificates may identify callers, asked on every call; while it returns
     *                {@code false}, every certificate is rejected with a {@link BadCredentialsException}
     * @throws NullPointerException if {@code trusted} is null
     */
    public SpiffeIdX509PrincipalExtractor(BooleanSupplier trusted) {
        this.trusted = Objects.requireNonNull(trusted, "trusted");
    }

    @Override
    public Object extractPrincipal(X509Certificate cert) {
        if (!this.trusted.getAsBoolean()) {
            throw new BadCredentialsException("client certificates are not verified by a SPIFFE bundle");
        }
        return SpiffeCertificates.spiffeId(cert)
                .map(Object::toString)
                .orElseThrow(() -> new BadCredentialsException("client certificate is not an X.509-SVID"));
    }
}
