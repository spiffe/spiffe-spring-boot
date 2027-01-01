package io.spiffe.springboot.security;

import io.spiffe.springboot.core.tls.SpiffeCertificates;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.web.authentication.preauth.x509.X509PrincipalExtractor;

import java.security.cert.X509Certificate;

/** The SPIFFE ID as principal name, unverified: only for chains the peer filter recorded (SpiffeHttpConfigurer). */
final class SpiffeIdX509PrincipalExtractor implements X509PrincipalExtractor {

    @Override
    public Object extractPrincipal(X509Certificate cert) {
        return SpiffeCertificates.spiffeId(cert)
                .map(Object::toString)
                .orElseThrow(() -> new BadCredentialsException("client certificate is not an X.509-SVID"));
    }
}
