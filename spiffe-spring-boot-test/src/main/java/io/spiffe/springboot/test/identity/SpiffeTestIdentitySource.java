package io.spiffe.springboot.test.identity;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.springboot.core.AbstractSpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.test.identity.internal.TestTrustDomain;
import io.spiffe.svid.jwtsvid.JwtSvid;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * An in-memory {@link io.spiffe.springboot.core.SpiffeIdentitySource} for tests, backed by a throwaway trust domain
 * instead of a Workload API.
 * <p>
 * It holds an X.509-SVID for its SPIFFE ID, valid for an hour either side of its issue time, the trust domain's
 * self-signed CA as its X.509 bundle, and the trust domain's JWT signing key as its only JWT bundle. As if federated
 * with them, it also answers X.509 bundle lookups for every other test trust domain the JVM has used, such as a
 * partner's in {@code spiffePeer("spiffe://partner.org/x")}, so callers from there are verified too. JWT-SVIDs are
 * signed locally and stay valid for five minutes. The trust domain's authorities are shared by every source, context
 * and test of the JVM, so the {@code spiffe} SSL bundles of two test applications in the same trust domain trust each
 * other, and a token minted with {@link #mintJwtSvid(String, String, String...)} is accepted by any of them.
 * <p>
 * {@link io.spiffe.springboot.test.autoconfigure.AutoConfigureSpiffe @AutoConfigureSpiffe} is the usual way to get one;
 * it can also be declared as a bean or used on its own.
 */
public final class SpiffeTestIdentitySource extends AbstractSpiffeIdentitySource {

    private static final Duration JWT_TTL = Duration.ofMinutes(5);

    private final SpiffeId spiffeId;

    private final TestTrustDomain trustDomain;

    /**
     * Creates a source for the given SPIFFE ID, with a fresh X.509-SVID already published.
     *
     * @param spiffeId the workload's SPIFFE ID, such as {@code spiffe://example.org/test}
     * @throws NullPointerException                           if {@code spiffeId} is {@code null}
     * @throws io.spiffe.exception.InvalidSpiffeIdException if {@code spiffeId} is not a valid SPIFFE ID
     */
    public SpiffeTestIdentitySource(String spiffeId) {
        super(Duration.ofSeconds(30));
        this.spiffeId = SpiffeId.parse(Objects.requireNonNull(spiffeId, "spiffeId"));
        this.trustDomain = TestTrustDomain.of(this.spiffeId.getTrustDomain());
        rotate();
        publishJwtBundles(JwtBundleSet.of(List.of(this.trustDomain.jwtBundle())));
    }

    /**
     * Issues and publishes a fresh X.509-SVID for the same SPIFFE ID, as an agent does on rotation.
     * <p>
     * Listeners, such as the {@code spiffe} SSL bundle, are notified asynchronously.
     *
     * @return the snapshot just published
     */
    public X509Snapshot rotate() {
        X509Snapshot next = new X509Snapshot(this.trustDomain.issue(this.spiffeId),
                X509BundleSet.of(List.of(this.trustDomain.x509Bundle())), Instant.now());
        publishX509(next);
        return next;
    }

    /**
     * Signs a JWT-SVID for another workload of this source's trust domain, for example to call a resource server
     * under test as that workload.
     *
     * @param subject        the SPIFFE ID the token names, in this source's trust domain
     * @param audience       the first audience of the token
     * @param extraAudiences further audiences of the token
     * @return the signed, compact-serialized token, valid for five minutes
     * @throws io.spiffe.exception.InvalidSpiffeIdException if {@code subject} is not a valid SPIFFE ID
     * @throws IllegalArgumentException                      if {@code subject} belongs to another trust domain
     */
    public String mintJwtSvid(String subject, String audience, String... extraAudiences) {
        SpiffeId id = SpiffeId.parse(subject);
        if (!id.getTrustDomain().equals(this.spiffeId.getTrustDomain())) {
            throw new IllegalArgumentException(subject + " is not in the trust domain "
                    + this.spiffeId.getTrustDomain());
        }
        return this.trustDomain.mintJwt(id, new ArrayList<>(audiences(audience, extraAudiences)), JWT_TTL);
    }

    @Override
    protected JwtSvid doFetchJwtSvid(String audience, String... extraAudiences) {
        Set<String> audiences = audiences(audience, extraAudiences);
        try {
            return JwtSvid.parseInsecure(this.trustDomain.mintJwt(this.spiffeId, new ArrayList<>(audiences), JWT_TTL),
                    audiences);
        } catch (Exception ex) {
            throw new IllegalStateException("Cannot parse the test JWT-SVID", ex);
        }
    }

    @Override
    public X509Bundle getBundleForTrustDomain(TrustDomain trustDomain) throws BundleNotFoundException {
        if (trustDomain.equals(this.spiffeId.getTrustDomain())) {
            return super.getBundleForTrustDomain(trustDomain);
        }
        TestTrustDomain other = TestTrustDomain.find(trustDomain);
        if (other == null) {
            throw new BundleNotFoundException("No test X.509 bundle for trust domain " + trustDomain);
        }
        return other.x509Bundle();
    }

    @Override
    public String sourceType() {
        return "test";
    }

    private static Set<String> audiences(String audience, String... extraAudiences) {
        Set<String> audiences = new LinkedHashSet<>();
        audiences.add(Objects.requireNonNull(audience, "audience"));
        if (extraAudiences != null) {
            audiences.addAll(List.of(extraAudiences));
        }
        return audiences;
    }
}
