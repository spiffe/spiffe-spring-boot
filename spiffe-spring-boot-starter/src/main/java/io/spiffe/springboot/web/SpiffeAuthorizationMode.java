package io.spiffe.springboot.web;

/**
 * What the peer authorization filters do with a request the {@link SpiffeAuthorizationPolicy} refuses.
 * <p>
 * Bound from {@code spiffe.mtls.server.mode}.
 */
public enum SpiffeAuthorizationMode {

    /** Refuse the request: 401 without an X.509-SVID, 403 for a SPIFFE ID that is not allowed. */
    ENFORCE,

    /** Log the request that would be refused, at most once a minute per caller, and let it through. */
    AUDIT
}
