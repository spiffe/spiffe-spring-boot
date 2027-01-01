package io.spiffe.springboot.core.tls;

import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests that the trust store copy never merges the bundles of different trust domains.
 */
class SpiffeKeyStoresTest {

    @Test
    @DisplayName("the trust store holds the authorities of the SVID's own trust domain, not the federated ones")
    void ownTrustDomainOnly() throws Exception {
        TestPki own = TestPki.forTrustDomain("example.org");
        TestPki partner = TestPki.forTrustDomain("partner.org");

        KeyStore store = SpiffeKeyStores.trustStore(own.snapshot("spiffe://example.org/app", partner));

        List<Certificate> certificates = new ArrayList<>();
        for (String alias : Collections.list(store.aliases())) {
            certificates.add(store.getCertificate(alias));
        }
        assertThat(certificates).containsExactly(own.ca());
    }
}
