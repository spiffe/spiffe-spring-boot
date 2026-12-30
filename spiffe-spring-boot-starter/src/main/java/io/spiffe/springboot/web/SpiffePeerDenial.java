package io.spiffe.springboot.web;

import io.spiffe.spiffeid.SpiffeId;

import java.util.Objects;

/**
 * A request the peer filter refused, or would have refused in audit mode.
 * <p>
 * Instances are immutable and compare by value.
 */
public final class SpiffePeerDenial {

    private final int status;

    private final SpiffeId peer;

    private final String method;

    private final String path;

    private final boolean enforced;

    private final String reason;

    private SpiffePeerDenial(int status, SpiffeId peer, String method, String path, boolean enforced, String reason) {
        this.status = status;
        this.peer = peer;
        this.method = method;
        this.path = path;
        this.enforced = enforced;
        this.reason = reason;
    }

    /**
     * Creates a denial, for example to test a {@link SpiffePeerDenialListener}.
     *
     * @param status   the HTTP status answered, or that audit mode would have answered
     * @param peer     the caller's SPIFFE ID, or {@code null} when it presented none
     * @param method   the HTTP method
     * @param path     the request path
     * @param enforced {@code true} if the request was refused, {@code false} if audit mode let it through
     * @param reason   why the policy refused the request
     * @return the denial
     */
    public static SpiffePeerDenial of(int status, SpiffeId peer, String method, String path, boolean enforced,
            String reason) {
        return new SpiffePeerDenial(status, peer, method, path, enforced, reason);
    }

    /**
     * Returns the HTTP status answered, or that audit mode would have answered.
     *
     * @return 401 when the caller presented no X.509-SVID, 403 when its SPIFFE ID is not allowed
     */
    public int status() {
        return this.status;
    }

    /**
     * Returns the caller's SPIFFE ID.
     *
     * @return the caller's SPIFFE ID, or {@code null} when it presented none
     */
    public SpiffeId peer() {
        return this.peer;
    }

    /**
     * Returns the HTTP method.
     *
     * @return the HTTP method
     */
    public String method() {
        return this.method;
    }

    /**
     * Returns the request path, context path included.
     *
     * @return the request path
     */
    public String path() {
        return this.path;
    }

    /**
     * Returns whether the request was refused.
     *
     * @return {@code true} if the request was refused, {@code false} if audit mode
     *         ({@code spiffe.mtls.server.mode=audit}) let it through
     */
    public boolean enforced() {
        return this.enforced;
    }

    /**
     * Returns why the policy refused the request.
     *
     * @return the reason, as given by the policy's {@link SpiffeAuthorizationPolicy.Decision#reason() decision}
     */
    public String reason() {
        return this.reason;
    }

    @Override
    public boolean equals(Object other) {
        return this == other || (other instanceof SpiffePeerDenial that && this.status == that.status
                && this.enforced == that.enforced && Objects.equals(this.peer, that.peer)
                && Objects.equals(this.method, that.method) && Objects.equals(this.path, that.path)
                && Objects.equals(this.reason, that.reason));
    }

    @Override
    public int hashCode() {
        return Objects.hash(this.status, this.peer, this.method, this.path, this.enforced, this.reason);
    }

    @Override
    public String toString() {
        return "SpiffePeerDenial[status=" + this.status + ", peer=" + this.peer + ", method=" + this.method
                + ", path=" + this.path + ", enforced=" + this.enforced + ", reason=" + this.reason + "]";
    }
}
