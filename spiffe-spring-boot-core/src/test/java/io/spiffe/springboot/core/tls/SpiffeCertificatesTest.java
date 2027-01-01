package io.spiffe.springboot.core.tls;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests that only a certificate with exactly one URI SAN, a SPIFFE ID, yields a SPIFFE ID.
 */
class SpiffeCertificatesTest {

    private static final String BOB = "spiffe://example.org/ns/demo/sa/bob";

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    @Test
    @DisplayName("one spiffe:// URI SAN is the SPIFFE ID")
    void single() throws CertificateException {
        assertThat(SpiffeCertificates.requireSpiffeId(this.pki.issueWithUriSans(BOB).leaf()))
                .isEqualTo(SpiffeId.parse(BOB));
    }

    @Test
    @DisplayName("a second URI SAN of any scheme, or a single one of another scheme, is refused")
    void notExactlyOneSpiffeUri() {
        for (X509Certificate leaf : new X509Certificate[] {
                this.pki.issueWithUriSans(BOB, "https://example.org/bob").leaf(),
                this.pki.issueWithUriSans("https://example.org/bob", BOB).leaf(),
                this.pki.issueWithUriSans(BOB, "spiffe://example.org/ns/demo/sa/carol").leaf(),
                this.pki.issueWithUriSans("https://example.org/bob").leaf() }) {
            assertThatThrownBy(() -> SpiffeCertificates.requireSpiffeId(leaf))
                    .isInstanceOf(CertificateException.class).hasMessageContaining("exactly one URI SAN");
            assertThat(SpiffeCertificates.spiffeId(leaf)).isEmpty();
        }
    }
}
