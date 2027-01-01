package io.spiffe.springboot.web;

import io.spiffe.spiffeid.SpiffeId;
import org.apache.commons.logging.LogFactory;
import org.springframework.util.AntPathMatcher;

import java.util.List;

/**
 * Where the caller's SPIFFE ID is kept on a request.
 *
 * @see SpiffePeerAuthorizationFilter
 * @see SpiffePeerWebFilter
 */
public final class SpiffePeers {

    /**
     * Request (servlet) or exchange (reactive) attribute holding the caller's SpiffeId.
     * <p>
     * The attribute is absent when the caller presented no X.509-SVID.
     */
    public static final String ATTRIBUTE = SpiffePeers.class.getName() + ".peer";

    static final String NO_SVID = "no SPIFFE X.509-SVID client certificate";

    private static final AntPathMatcher PATHS = new AntPathMatcher();

    private SpiffePeers() {
    }

    /** True when {@code path} is canonical and matches one of the Ant-style {@code patterns}; anything else is enforced. */
    static boolean isExcluded(String path, List<String> patterns) {
        // A raw path that a container would normalise (/actuator/..;/admin reaches /admin) must not match /actuator/**.
        return isCanonical(path) && patterns.stream().anyMatch(pattern -> PATHS.match(pattern, path));
    }

    /** True when the raw path has no dot segments, path parameters, escapes, empty segments or backslashes. */
    static boolean isCanonical(String path) {
        if (path.isEmpty() || path.charAt(0) != '/' || path.contains("//")) {
            return false;
        }
        if (path.indexOf(';') >= 0 || path.indexOf('%') >= 0 || path.indexOf('\\') >= 0) {
            return false;
        }
        for (String segment : path.split("/")) {
            if (segment.equals(".") || segment.equals("..")) {
                return false;
            }
        }
        return true;
    }

    static Object convert(SpiffeId id, Class<?> type) {
        if (id == null) {
            return null;
        }
        return String.class.equals(type) ? id.toString() : id;
    }

    /** The reason a decision gives for a refusal; a policy that answered nothing, or gave none, gets a fixed one. */
    static String reason(SpiffeAuthorizationPolicy.Decision decision) {
        return (decision != null && decision.reason() != null) ? decision.reason() : "the request is not allowed";
    }

    /** Tells each listener about a refused request, or one audit mode let through; a failing listener is skipped. */
    static void denied(List<SpiffePeerDenialListener> listeners, int status, SpiffeId peer, String method, String path,
            boolean enforced, String reason) {
        if (listeners.isEmpty()) {
            return;
        }
        SpiffePeerDenial denial = new SpiffePeerDenial(status, peer, method, path, enforced, reason);
        for (SpiffePeerDenialListener listener : listeners) {
            try {
                listener.onDenied(denial);
            } catch (RuntimeException ex) {
                LogFactory.getLog(SpiffePeers.class).warn("SPIFFE peer denial listener failed", ex);
            }
        }
    }
}
