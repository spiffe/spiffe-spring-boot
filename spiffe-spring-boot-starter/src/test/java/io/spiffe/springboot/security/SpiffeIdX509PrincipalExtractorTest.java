package io.spiffe.springboot.security;

import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;

import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SpiffeIdX509PrincipalExtractorTest {

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    @Test
    @DisplayName("the principal is the SPIFFE ID; a non-SVID certificate is bad credentials")
    void extractor() {
        SpiffeIdX509PrincipalExtractor extractor = new SpiffeIdX509PrincipalExtractor();
        assertThat(extractor.extractPrincipal(this.pki.issue("spiffe://example.org/a").leaf()))
                .isEqualTo("spiffe://example.org/a");
        X509Certificate notAnSvid = this.pki.issueWithoutUriSan().leaf();
        assertThatThrownBy(() -> extractor.extractPrincipal(notAnSvid))
                .isInstanceOf(BadCredentialsException.class);
    }
}
