package io.spiffe.springboot.web;

import io.spiffe.bundle.BundleSource;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.tls.SpiffeCertificates;
import io.spiffe.svid.x509svid.X509SvidValidator;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/** Reads a caller's SPIFFE ID only from a chain that the bundle of the ID's own trust domain verifies. */
final class SpiffeChainVerifier {

    private static final Log log = LogFactory.getLog(SpiffeChainVerifier.class);

    private static final int CACHE_SIZE = 1024;

    private final BundleSource<X509Bundle> bundles;

    // Keyed by the whole chain; an entry counts only while its trust domain's bundle is the one it was verified with.
    private final Map<List<X509Certificate>, Verified> cache = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<List<X509Certificate>, Verified> eldest) {
                    return size() > CACHE_SIZE;
                }
            });

    SpiffeChainVerifier(BundleSource<X509Bundle> bundles) {
        this.bundles = Objects.requireNonNull(bundles, "bundles");
    }

    /** The leaf's SPIFFE ID if the chain is an X.509-SVID that its trust domain's bundle verifies, else empty. */
    Optional<SpiffeId> verify(Object chain) {
        List<X509Certificate> certificates = certificates(chain);
        if (certificates.isEmpty()) {
            return Optional.empty();
        }
        X509Certificate leaf = certificates.get(0);
        Optional<SpiffeId> id = SpiffeCertificates.spiffeId(leaf);
        if (id.isEmpty()) {
            return id;
        }
        X509Bundle bundle;
        try {
            bundle = this.bundles.getBundleForTrustDomain(id.get().getTrustDomain());
        } catch (BundleNotFoundException ex) {
            log.debug("No bundle for the trust domain of client certificate " + id.get());
            return Optional.empty();
        }
        Verified verified = this.cache.get(certificates);
        if (verified == null || verified.bundle != bundle) {
            verified = new Verified(bundle, verify(certificates, bundle, id.get()));
            this.cache.put(certificates, verified);
        }
        return (verified.valid && isCurrent(certificates)) ? id : Optional.empty();
    }

    private static boolean verify(List<X509Certificate> certificates, X509Bundle bundle, SpiffeId id) {
        try {
            X509SvidValidator.verifyChain(certificates, trustDomain -> bundle);
            return true;
        } catch (CertificateException | BundleNotFoundException | RuntimeException ex) {
            log.debug("Client certificate " + id + " is not verified by its trust domain's bundle: " + ex.getMessage());
            return false;
        }
    }

    // The cached verification says nothing about time: every certificate of the chain must still be valid now.
    private static boolean isCurrent(List<X509Certificate> certificates) {
        try {
            for (X509Certificate certificate : certificates) {
                certificate.checkValidity();
            }
            return true;
        } catch (CertificateException ex) {
            return false;
        }
    }

    private static List<X509Certificate> certificates(Object chain) {
        if (!(chain instanceof Certificate[] array) || array.length == 0) {
            return List.of();
        }
        List<X509Certificate> certificates = new ArrayList<>(array.length);
        for (Certificate certificate : array) {
            if (!(certificate instanceof X509Certificate x509)) {
                return List.of();
            }
            certificates.add(x509);
        }
        return List.copyOf(certificates);
    }

    private record Verified(X509Bundle bundle, boolean valid) {
    }
}
