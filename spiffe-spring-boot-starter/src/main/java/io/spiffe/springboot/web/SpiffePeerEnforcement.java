package io.spiffe.springboot.web;

import io.spiffe.spiffeid.SpiffeId;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/** The settings and the decision shared by the servlet and the reactive peer filters. */
final class SpiffePeerEnforcement {

    private static final Log log = LogFactory.getLog(SpiffePeerEnforcement.class);

    private final SpiffeAuthorizationPolicy policy;

    private final SpiffeAuditLog audit = new SpiffeAuditLog();

    private volatile List<String> excludePaths = List.of();

    private volatile SpiffeAuthorizationMode mode = SpiffeAuthorizationMode.ENFORCE;

    private volatile List<SpiffePeerDenialListener> denialListeners = List.of();

    SpiffePeerEnforcement(SpiffeAuthorizationPolicy policy) {
        this.policy = Objects.requireNonNull(policy, "policy");
    }

    void setExcludePaths(List<String> excludePaths) {
        this.excludePaths = List.copyOf(excludePaths);
    }

    void setMode(SpiffeAuthorizationMode mode) {
        this.mode = Objects.requireNonNull(mode, "mode");
    }

    void setDenialListeners(List<SpiffePeerDenialListener> denialListeners) {
        this.denialListeners = List.copyOf(denialListeners);
    }

    /** Returns the refusal to answer, or {@code null} when the request proceeds; the policy is asked about path. */
    Refusal check(SpiffeId peer, String method, String excludedPath, String path, String fullPath) {
        if (SpiffePeers.isExcluded(excludedPath, this.excludePaths)) {
            return null;
        }
        SpiffeAuthorizationPolicy.Decision decision = this.policy
                .authorize(new SpiffeAuthorizationPolicy.Request(peer, method, path));
        // A policy that answers nothing has not allowed the request.
        if (decision != null && decision.allowed()) {
            return null;
        }
        int status = (peer == null) ? 401 : 403;
        String reason = SpiffePeers.reason(decision);
        boolean enforced = this.mode == SpiffeAuthorizationMode.ENFORCE;
        SpiffePeers.denied(this.denialListeners, status, peer, method, fullPath, enforced, reason);
        if (!enforced) {
            this.audit.refused(method, fullPath, Optional.ofNullable(peer), status, reason);
            return null;
        }
        if (log.isDebugEnabled()) {
            log.debug("Refused " + method + " " + SpiffeAuditLog.sanitize(fullPath) + " (" + status + ", "
                    + SpiffeAuditLog.sanitize(reason) + ")");
        }
        return new Refusal(status);
    }

    /** The HTTP status a refused request is answered with; the reason is for the logs and the listeners only. */
    record Refusal(int status) {
    }
}
