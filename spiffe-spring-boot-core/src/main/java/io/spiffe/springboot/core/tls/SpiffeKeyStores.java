package io.spiffe.springboot.core.tls;

import io.spiffe.provider.SpiffeProviderConstants;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;

import java.security.KeyStore;
import java.security.cert.X509Certificate;

/**
 * In-memory PKCS#12 copies of a snapshot, for servers such as Tomcat that read key stores rather than key managers.
 * <p>
 * The stores are point-in-time copies: they do not follow rotation, so callers must rebuild them when the snapshot
 * changes.
 */
public final class SpiffeKeyStores {

    private SpiffeKeyStores() {
    }

    /**
     * Builds a PKCS#12 key store holding the SVID's private key and certificate chain under
     * {@link SpiffeProviderConstants#DEFAULT_ALIAS}.
     *
     * @param snapshot the snapshot to copy
     * @param password the password protecting the key entry
     * @return a new in-memory key store
     * @throws SpiffeIdentityException if the key store cannot be created or populated, including when {@code snapshot}
     *                                 is null
     */
    public static KeyStore keyStore(X509Snapshot snapshot, char[] password) {
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            store.setKeyEntry(SpiffeProviderConstants.DEFAULT_ALIAS, snapshot.svid().getPrivateKey(), password,
                    snapshot.svid().getChainArray());
            return store;
        } catch (Exception ex) {
            throw new SpiffeIdentityException("cannot build a key store from the X.509 SVID", ex);
        }
    }

    /**
     * Builds a PKCS#12 trust store holding the X.509 authorities of the SVID's own trust domain only.
     * <p>
     * Entries are aliased {@code <trust-domain>-<n>}. The authorities of federated trust domains are left out: SPIFFE
     * Federation forbids merging the bundles of different trust domains into one trust store, where each authority
     * would be trusted to issue SVIDs of any trust domain. A trust manager built from this store therefore accepts
     * peers of the workload's own trust domain only, performs plain PKIX validation and does not check the peer's
     * SPIFFE ID. Prefer {@link io.spiffe.provider.SpiffeTrustManager}, which validates each peer against its own trust
     * domain's bundle, federated ones included, where the server or client accepts a trust manager.
     *
     * @param snapshot the snapshot whose own trust domain's bundle is copied
     * @return a new in-memory trust store
     * @throws SpiffeIdentityException if the trust store cannot be created or populated, including when
     *                                 {@code snapshot} is null or has no bundle for the SVID's trust domain
     */
    public static KeyStore trustStore(X509Snapshot snapshot) {
        try {
            KeyStore store = KeyStore.getInstance("PKCS12");
            store.load(null, null);
            TrustDomain own = snapshot.svid().getSpiffeId().getTrustDomain();
            int i = 0;
            for (X509Certificate authority : snapshot.bundles().getBundleForTrustDomain(own).getX509Authorities()) {
                store.setCertificateEntry(own.getName() + "-" + (i++), authority);
            }
            return store;
        } catch (Exception ex) {
            throw new SpiffeIdentityException("cannot build a trust store from the X.509 bundles", ex);
        }
    }
}
