package io.spiffe.springboot.web;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;

import java.util.Objects;

/**
 * Decides whether an mTLS caller may make a request. The peer authorization filters ask it for every request that is
 * not on an excluded path.
 * <p>
 * The starter's policy is built from {@code spiffe.mtls.server.allowed-ids} and {@code spiffe.mtls.server.rules}.
 * An application replaces it by defining a bean of this type, for example to
 * ask a policy engine or to read rules from a database:
 *
 * <pre>{@code
 * @Bean
 * SpiffeAuthorizationPolicy policy(Entitlements entitlements) {
 *     return request -> request.hasPeer() && entitlements.allows(request.peer(), request.method(), request.path())
 *             ? Decision.allow() : Decision.deny("not entitled");
 * }
 * }</pre>
 *
 * A denied request is answered with 401 when the caller presented no X.509-SVID, and with 403 otherwise. The policy is
 * called on the request thread, of a servlet container or of an event loop, so it must not block for long; a policy
 * that calls a remote service should cache its answers.
 */
@FunctionalInterface
public interface SpiffeAuthorizationPolicy {

    /**
     * Decides on a request.
     *
     * @param request the caller and what it asks for
     * @return the decision, never {@code null}
     */
    Decision authorize(Request request);

    /**
     * Returns the policy of a single allow-list: any request when the list accepts any SPIFFE ID, and otherwise only
     * callers that present an X.509-SVID with a SPIFFE ID on the list.
     *
     * @param allowed the SPIFFE IDs allowed to call
     * @return the policy
     */
    static SpiffeAuthorizationPolicy allowing(SpiffeIdMatcher allowed) {
        Objects.requireNonNull(allowed, "allowed");
        return request -> allowed.isAny() ? Decision.allow() : Decision.of(request, allowed);
    }

    /**
     * The caller and what it asks for.
     * <p>
     * Instances are immutable and compare by value.
     */
    final class Request {

        private final SpiffeId peer;

        private final String method;

        private final String path;

        private Request(SpiffeId peer, String method, String path) {
            this.peer = peer;
            this.method = Objects.requireNonNull(method, "method");
            this.path = Objects.requireNonNull(path, "path");
        }

        /**
         * Creates a request.
         *
         * @param peer   the caller's SPIFFE ID, or {@code null} when the caller presented no X.509-SVID
         * @param method the HTTP method, in upper case
         * @param path   the request path within the application, as the caller sent it
         * @return the request
         * @throws NullPointerException if {@code method} or {@code path} is null
         */
        public static Request of(SpiffeId peer, String method, String path) {
            return new Request(peer, method, path);
        }

        /**
         * Returns the caller's SPIFFE ID, from a certificate chain the TLS layer has verified.
         *
         * @return the caller's SPIFFE ID, or {@code null} when the caller presented no X.509-SVID
         */
        public SpiffeId peer() {
            return this.peer;
        }

        /**
         * Returns the HTTP method.
         *
         * @return the HTTP method, in upper case
         */
        public String method() {
            return this.method;
        }

        /**
         * Returns the request path within the application, as the caller sent it: not decoded and not normalised.
         * <p>
         * A policy that matches on it must treat {@code %2e}, {@code ;} and the like with the same care as the
         * framework that dispatches the request.
         *
         * @return the raw request path
         */
        public String path() {
            return this.path;
        }

        /**
         * Returns whether the caller presented an X.509-SVID.
         *
         * @return {@code true} if {@link #peer()} is not {@code null}
         */
        public boolean hasPeer() {
            return this.peer != null;
        }

        @Override
        public boolean equals(Object other) {
            return this == other || (other instanceof Request that && Objects.equals(this.peer, that.peer)
                    && this.method.equals(that.method) && this.path.equals(that.path));
        }

        @Override
        public int hashCode() {
            return Objects.hash(this.peer, this.method, this.path);
        }

        @Override
        public String toString() {
            return "Request[peer=" + this.peer + ", method=" + this.method + ", path=" + this.path + "]";
        }
    }

    /**
     * A decision, with the reason of a refusal for the response and the logs.
     * <p>
     * Instances are immutable and compare by value; create them with {@link #allow()}, {@link #deny(String)} or
     * {@link #of(Request, SpiffeIdMatcher)}.
     */
    final class Decision {

        private static final Decision ALLOW = new Decision(true, null);

        private final boolean allowed;

        private final String reason;

        private Decision(boolean allowed, String reason) {
            this.allowed = allowed;
            this.reason = reason;
        }

        /**
         * Lets the request proceed.
         *
         * @return the decision
         */
        public static Decision allow() {
            return ALLOW;
        }

        /**
         * Refuses the request.
         *
         * @param reason why, in a few words; sent to the caller as the error message, so it must not reveal a secret
         * @return the decision
         * @throws NullPointerException if {@code reason} is null
         */
        public static Decision deny(String reason) {
            return new Decision(false, Objects.requireNonNull(reason, "reason"));
        }

        /**
         * Allows a caller that presents an X.509-SVID with one of the given SPIFFE IDs, and refuses any other.
         *
         * @param request the request
         * @param allowed the SPIFFE IDs allowed to make it
         * @return the decision
         */
        public static Decision of(Request request, SpiffeIdMatcher allowed) {
            if (!request.hasPeer()) {
                return deny("a SPIFFE X.509-SVID client certificate is required");
            }
            return allowed.matches(request.peer()) ? ALLOW : deny("SPIFFE ID " + request.peer() + " is not allowed");
        }

        /**
         * Returns whether the request may proceed.
         *
         * @return {@code true} if the request is allowed
         */
        public boolean allowed() {
            return this.allowed;
        }

        /**
         * Returns why the request may not proceed.
         *
         * @return the reason of a refusal; {@code null} when allowed
         */
        public String reason() {
            return this.reason;
        }

        @Override
        public boolean equals(Object other) {
            return this == other || (other instanceof Decision that && this.allowed == that.allowed
                    && Objects.equals(this.reason, that.reason));
        }

        @Override
        public int hashCode() {
            return Objects.hash(this.allowed, this.reason);
        }

        @Override
        public String toString() {
            return this.allowed ? "Decision[allowed]" : "Decision[denied: " + this.reason + "]";
        }
    }
}
