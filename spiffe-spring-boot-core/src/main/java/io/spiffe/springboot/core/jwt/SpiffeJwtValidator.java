package io.spiffe.springboot.core.jwt;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.svid.jwtsvid.JwtSvid;

import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.function.Supplier;

/**
 * Validates an inbound JWT-SVID: signature against the live JWT bundles, expiry, audience, then the allowed SPIFFE IDs.
 * <p>
 * Validation fails closed: every failure is reported as an exception and no SVID is returned. A token is accepted when
 * its {@code aud} claim contains <em>at least one</em> of the expected audiences, as Spring Security's audience
 * validation does. The JWT bundles are read from the supplier on every call, so bundle rotation applies without
 * rebuilding the validator.
 * <p>
 * Callers present the same token many times (JWT-SVID clients reuse one for half its lifetime), so the validator keeps
 * the last validated tokens, up to {@value #MAX_CACHED_TOKENS}, keyed by the whole token string. A cached token is
 * served without verifying its signature again while it has not expired according to the validator's clock and the
 * supplier still returns the very bundle set it was verified against: any new bundle set instance discards the cache,
 * so the supplier should return a new instance on every change rather than alter one in place with
 * {@code JwtBundleSet.put}, which the validator cannot notice. Failures are never cached.
 * <p>
 * Instances are thread-safe, provided the bundle supplier is.
 */
public final class SpiffeJwtValidator {

    /** The most validated tokens kept; the cache is emptied when it would grow beyond this. */
    public static final int MAX_CACHED_TOKENS = 1024;

    private record Validated(JwtSvid svid, JwtBundleSet bundles) {
    }

    private final Supplier<JwtBundleSet> bundles;

    private final Set<String> audiences;

    private final List<Set<String>> candidates;

    private final SpiffeIdMatcher allowed;

    private final Clock clock;

    private final ConcurrentMap<String, Validated> validated = new ConcurrentHashMap<>();

    // The bundle set the cache was last filled from; a different instance clears it.
    private volatile JwtBundleSet cachedFor;

    /**
     * Creates a validator that checks the expiry of cached tokens with the system UTC clock.
     *
     * @param bundles   supplies the current JWT bundles; called on every validation
     * @param audiences the expected audiences, copied; a token must carry at least one of them in its {@code aud} claim
     * @param allowed   the SPIFFE IDs accepted as token subject
     * @throws NullPointerException     if any argument is null or {@code audiences} contains null
     * @throws IllegalArgumentException if {@code audiences} is empty
     */
    public SpiffeJwtValidator(Supplier<JwtBundleSet> bundles, Set<String> audiences, SpiffeIdMatcher allowed) {
        this(bundles, audiences, allowed, Clock.systemUTC());
    }

    /**
     * Creates a validator that checks the expiry of cached tokens with the given clock.
     *
     * @param bundles   supplies the current JWT bundles; called on every validation
     * @param audiences the expected audiences, copied; a token must carry at least one of them in its {@code aud} claim
     * @param allowed   the SPIFFE IDs accepted as token subject
     * @param clock     the clock that decides whether a cached token has expired
     * @throws NullPointerException     if any argument is null or {@code audiences} contains null
     * @throws IllegalArgumentException if {@code audiences} is empty
     */
    public SpiffeJwtValidator(Supplier<JwtBundleSet> bundles, Set<String> audiences, SpiffeIdMatcher allowed,
            Clock clock) {
        this.bundles = Objects.requireNonNull(bundles, "bundles");
        this.audiences = Set.copyOf(audiences);
        this.allowed = Objects.requireNonNull(allowed, "allowed");
        this.clock = Objects.requireNonNull(clock, "clock");
        if (this.audiences.isEmpty()) {
            throw new IllegalArgumentException("at least one expected audience is required to validate JWT-SVIDs");
        }
        this.candidates = this.audiences.stream().sorted().map(Set::of).toList();
    }

    /**
     * Parses and validates a JWT-SVID.
     * <p>
     * Picks an expected audience that the token carries, then checks, through {@code JwtSvid.parseAndValidate} with
     * that audience, the token's structure and algorithm, the audience, the expiry, and the signature against the
     * authority of the current bundle for the subject's trust domain; then checks the subject SPIFFE ID against the
     * allowed IDs. A token validated before against the same bundle set is only checked for expiry.
     *
     * @param token the compact-serialized JWT-SVID, for example a bearer token
     * @return the validated JWT-SVID
     * @throws JwtSvidException        if the token is blank or malformed, has expired, carries none of the expected
     *                                 audiences, has no bundle or authority for its trust domain, has an invalid
     *                                 signature, or has a SPIFFE ID that is not allowed
     * @throws SpiffeIdentityException if no JWT bundles are available yet (the supplier returned null)
     * @throws NullPointerException    if {@code token} is null
     */
    public JwtSvid validate(String token) throws JwtSvidException {
        Objects.requireNonNull(token, "token");
        JwtBundleSet current = this.bundles.get();
        if (current == null) {
            throw new SpiffeIdentityException("no JWT bundles are available yet to validate a JWT-SVID");
        }
        if (this.cachedFor != current) {
            this.cachedFor = current;
            this.validated.clear();
        }
        Validated hit = this.validated.get(token);
        // The bundle check also covers an entry put by a validation that started before the bundles changed.
        if (hit != null && hit.bundles() == current) {
            if (hit.svid().getExpiry().toInstant().isBefore(this.clock.instant())) {
                this.validated.remove(token, hit);
                throw new JwtSvidException("Token has expired");
            }
            return hit.svid();
        }
        JwtSvid svid = verify(token, current);
        if (!this.allowed.matches(svid.getSpiffeId())) {
            throw new JwtSvidException("SPIFFE ID " + svid.getSpiffeId() + " is not allowed: " + this.allowed);
        }
        remember(token, new Validated(svid, current));
        return svid;
    }

    private JwtSvid verify(String token, JwtBundleSet current) throws JwtSvidException {
        try {
            return JwtSvid.parseAndValidate(token, current, acceptedAudience(token));
        } catch (BundleNotFoundException | AuthorityNotFoundException ex) {
            throw new JwtSvidException(ex.getMessage(), ex);
        } catch (IllegalArgumentException ex) {
            throw new JwtSvidException("malformed JWT-SVID: " + ex.getMessage(), ex);
        }
    }

    /** The one expected audience to verify the token against, read without verifying its signature. */
    private Set<String> acceptedAudience(String token) throws JwtSvidException {
        if (this.candidates.size() == 1) {
            return this.candidates.get(0);
        }
        // Core has no JSON parser of its own: an unverified parse per candidate is still far cheaper than a signature.
        JwtSvidException last = null;
        for (Set<String> candidate : this.candidates) {
            try {
                JwtSvid.parseInsecure(token, candidate);
                return candidate;
            } catch (JwtSvidException ex) {
                last = ex;
            }
        }
        throw new JwtSvidException("JWT-SVID refused for each accepted audience " + this.audiences.stream().sorted()
                .toList() + ": " + last.getMessage(), last);
    }

    private void remember(String token, Validated entry) {
        if (this.validated.size() >= MAX_CACHED_TOKENS) {
            this.validated.values().removeIf(v -> v.svid().getExpiry().toInstant().isBefore(this.clock.instant()));
            if (this.validated.size() >= MAX_CACHED_TOKENS) {
                this.validated.clear();
            }
        }
        this.validated.put(token, entry);
    }
}
