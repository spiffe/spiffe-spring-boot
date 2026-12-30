package io.spiffe.springboot.core.jwt;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.AuthorityNotFoundException;
import io.spiffe.exception.BundleNotFoundException;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.svid.jwtsvid.JwtSvid;

import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Validates an inbound JWT-SVID: signature against the live JWT bundles, expiry, audience, then the allowed SPIFFE IDs.
 * <p>
 * Validation fails closed: every failure is reported as an exception and no SVID is returned. A token is accepted when
 * its {@code aud} claim contains <em>at least one</em> of the expected audiences, as Spring Security's audience
 * validation does. The JWT bundles are read from the supplier on every call, so bundle rotation applies without
 * rebuilding the validator.
 * <p>
 * Instances are immutable and thread-safe, provided the bundle supplier is.
 */
public final class SpiffeJwtValidator {

    private final Supplier<JwtBundleSet> bundles;

    private final Set<String> audiences;

    private final List<Set<String>> candidates;

    private final SpiffeIdMatcher allowed;

    /**
     * Creates a validator.
     *
     * @param bundles   supplies the current JWT bundles; called on every validation
     * @param audiences the expected audiences, copied; a token must carry at least one of them in its {@code aud} claim
     * @param allowed   the SPIFFE IDs accepted as token subject
     * @throws NullPointerException     if any argument is null or {@code audiences} contains null
     * @throws IllegalArgumentException if {@code audiences} is empty
     */
    public SpiffeJwtValidator(Supplier<JwtBundleSet> bundles, Set<String> audiences, SpiffeIdMatcher allowed) {
        this.bundles = Objects.requireNonNull(bundles, "bundles");
        this.audiences = Set.copyOf(audiences);
        this.allowed = Objects.requireNonNull(allowed, "allowed");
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
     * allowed IDs.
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
        JwtBundleSet current = this.bundles.get();
        if (current == null) {
            throw new SpiffeIdentityException("no JWT bundles are available yet to validate a JWT-SVID");
        }
        JwtSvid svid;
        try {
            svid = JwtSvid.parseAndValidate(token, current, acceptedAudience(token));
        } catch (BundleNotFoundException | AuthorityNotFoundException ex) {
            throw new JwtSvidException(ex.getMessage(), ex);
        } catch (IllegalArgumentException ex) {
            throw new JwtSvidException("malformed JWT-SVID: " + ex.getMessage(), ex);
        }
        if (!this.allowed.matches(svid.getSpiffeId())) {
            throw new JwtSvidException("SPIFFE ID " + svid.getSpiffeId() + " is not allowed: " + this.allowed);
        }
        return svid;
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
}
