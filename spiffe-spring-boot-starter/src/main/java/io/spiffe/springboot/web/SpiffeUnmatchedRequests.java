package io.spiffe.springboot.web;

/**
 * What happens to a request that no rule in {@code spiffe.mtls.server.rules} matches, when there is no
 * {@code spiffe.mtls.server.allowed-ids} to decide.
 * <p>
 * Bound from {@code spiffe.mtls.server.unmatched-requests}, which defaults to {@link #DENY}.
 */
public enum SpiffeUnmatchedRequests {

    /** Refuse the request: 401 without an X.509-SVID, 403 with one. */
    DENY,

    /** Let the request through unchecked, with or without an X.509-SVID. */
    ALLOW
}
