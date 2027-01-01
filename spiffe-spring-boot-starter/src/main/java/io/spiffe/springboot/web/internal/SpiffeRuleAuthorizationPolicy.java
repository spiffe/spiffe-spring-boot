package io.spiffe.springboot.web.internal;

import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.web.SpiffeAuthorizationPolicy;
import io.spiffe.springboot.web.SpiffeUnmatchedRequests;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.http.server.PathContainer;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * The starter's {@link SpiffeAuthorizationPolicy}: rules per path, then a list for everything else.
 * <p>
 * The first rule whose paths, and methods if it names any, match the request decides: the caller must present an
 * X.509-SVID with one of that rule's SPIFFE IDs. A request that matches no rule falls to the general list. When that
 * list is empty, {@link SpiffeUnmatchedRequests} decides, {@code DENY} unless set. Without rules and without a
 * list there is no check: any request is allowed, with or without an X.509-SVID.
 * <p>
 * Paths are matched the way Spring MVC and WebFlux match them to find a handler: as {@link PathPattern}s, against the
 * path within the application with each segment decoded and its {@code ;parameters} dropped. A rule for
 * {@code /admin/**} therefore also covers {@code /%61dmin/x} and {@code /admin;v=1/x}. Rule paths are written
 * without the {@linkplain Settings#servletPath() servlet path}: one that starts with it could mean a path with or
 * without it, so such settings are not valid. A path that a container or
 * another framework could still read differently is refused outright while rules are in place, whoever the caller
 * is: one with a dot segment, an empty segment, a backslash, or an encoded slash, backslash, dot or percent sign.
 * <p>
 * The policy follows its {@link Settings}: they are read on every request and parsed again only when they have
 * changed. If new settings are invalid, would stop checking the requests that no rule matches, or would leave no rule
 * and no list, the last ones stay in force and a warning is logged. With {@link SpiffeUnmatchedRequests#ALLOW}, new
 * settings that remove or narrow a rule do apply, and the paths it covered are then no longer checked.
 */
public final class SpiffeRuleAuthorizationPolicy implements SpiffeAuthorizationPolicy {

    private static final Log log = LogFactory.getLog(SpiffeRuleAuthorizationPolicy.class);

    private static final List<String> AMBIGUOUS = List.of("//", "\\", "%2f", "%5c", "%2e", "%25", "%00");

    private final Supplier<Settings> source;

    private final AtomicReference<Compiled> current = new AtomicReference<>();

    private final AtomicReference<Settings> refused = new AtomicReference<>();

    /**
     * Creates a policy that follows a source of settings.
     *
     * @param source supplies the current settings, for example from configuration properties that can be bound again
     * @throws IllegalArgumentException if the first settings are not valid
     */
    public SpiffeRuleAuthorizationPolicy(Supplier<Settings> source) {
        this.source = Objects.requireNonNull(source, "source");
        this.current.set(new Compiled(source.get()));
    }

    /**
     * Creates a policy with fixed settings.
     *
     * @param settings the rules and the general list
     * @throws IllegalArgumentException if the settings are not valid
     */
    public SpiffeRuleAuthorizationPolicy(Settings settings) {
        this(() -> settings);
    }

    @Override
    public Decision authorize(Request request) {
        Compiled compiled = compiled();
        if (!compiled.rules.isEmpty()) {
            if (isAmbiguous(request.path())) {
                return Decision.deny("the request path is not in canonical form");
            }
            PathContainer path = PathContainer.parsePath(request.path());
            if (hasDotSegment(path)) {
                return Decision.deny("the request path is not in canonical form");
            }
            for (CompiledRule rule : compiled.rules) {
                if (rule.matches(request.method(), path)) {
                    return Decision.of(request, rule.allowed);
                }
            }
        }
        if (compiled.allowed != null) {
            return Decision.of(request, compiled.allowed);
        }
        return compiled.settings.leavesUnmatchedUnchecked() ? Decision.allow()
                : Decision.deny("no rule allows the request");
    }

    private Compiled compiled() {
        Compiled last = this.current.get();
        Settings now = this.source.get();
        if (last.settings.equals(now)) {
            return last;
        }
        if (opens(last.settings, now)) {
            if (!now.equals(this.refused.getAndSet(now))) {
                log.warn("Ignoring the new mTLS authorization rules, which would stop checking requests that the "
                        + "previous ones checked; restart the application to apply them: " + now);
            }
            return last;
        }
        try {
            Compiled next = new Compiled(now);
            this.current.set(next);
            log.info("mTLS authorization rules changed: " + next.settings);
            return next;
        } catch (RuntimeException ex) {
            if (!now.equals(this.refused.getAndSet(now))) {
                log.warn("Ignoring the new mTLS authorization rules, which are not valid; the previous ones stay in "
                        + "force: " + ex.getMessage(), ex);
            }
            return last;
        }
    }

    // A refresh can neither open the fallback nor drop every rule; with the fallback open it may drop one rule.
    private static boolean opens(Settings last, Settings now) {
        return now.leavesUnmatchedUnchecked()
                && (!last.leavesUnmatchedUnchecked() || (now.rules().isEmpty() && !last.rules().isEmpty()));
    }

    private static boolean isAmbiguous(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        return AMBIGUOUS.stream().anyMatch(lower::contains);
    }

    private static boolean hasDotSegment(PathContainer path) {
        return path.elements().stream().anyMatch(element -> element instanceof PathContainer.PathSegment segment
                && (segment.valueToMatch().equals(".") || segment.valueToMatch().equals("..")));
    }

    /**
     * What the policy enforces.
     *
     * @param rules      the rules per path, in the order they are tried
     * @param allowedIds the SPIFFE ID patterns for a request that matches no rule
     * @param unmatched   what happens to a request that matches no rule when {@code allowedIds} is empty;
     *                    {@code null} when it is not set, which denies
     * @param servletPath the path Spring MVC's {@code DispatcherServlet} is mapped to, such as {@code /api}, which
     *                    no rule path may start with; empty for the root
     */
    public record Settings(List<Rule> rules, List<String> allowedIds, SpiffeUnmatchedRequests unmatched,
            String servletPath) {

        /**
         * Creates settings from copies of the lists, so they can be compared with later ones.
         */
        public Settings {
            rules = List.copyOf(rules);
            allowedIds = List.copyOf(allowedIds);
            Objects.requireNonNull(servletPath, "servletPath");
        }

        /**
         * Creates settings for a {@code DispatcherServlet} mapped to the root.
         *
         * @param rules      the rules per path, in the order they are tried
         * @param allowedIds the SPIFFE ID patterns for a request that matches no rule
         * @param unmatched  what happens to a request that matches no rule when {@code allowedIds} is empty;
         *                   {@code null} when it is not set, which denies
         */
        public Settings(List<Rule> rules, List<String> allowedIds, SpiffeUnmatchedRequests unmatched) {
            this(rules, allowedIds, unmatched, "");
        }

        private boolean leavesUnmatchedUnchecked() {
            return this.allowedIds.isEmpty()
                    && (this.rules.isEmpty() || this.unmatched == SpiffeUnmatchedRequests.ALLOW);
        }
    }

    /**
     * A rule: who may call some paths.
     *
     * @param paths      the path patterns the rule covers, in Spring's {@link PathPattern} syntax, such as
     *                   {@code /admin/**}; at least one
     * @param methods    the HTTP methods the rule covers; empty covers all, and {@code GET} covers {@code HEAD} too
     * @param allowedIds the SPIFFE ID patterns a caller must match; at least one
     */
    public record Rule(List<String> paths, List<String> methods, List<String> allowedIds) {

        /**
         * Creates a rule from copies of the lists.
         */
        public Rule {
            paths = List.copyOf(paths);
            methods = List.copyOf(methods);
            allowedIds = List.copyOf(allowedIds);
        }
    }

    private static final class Compiled {

        private final Settings settings;

        private final List<CompiledRule> rules;

        /** The general list, or {@code null} when there is none. */
        private final SpiffeIdMatcher allowed;

        Compiled(Settings settings) {
            this.settings = settings;
            this.rules = settings.rules().stream().map(rule -> new CompiledRule(rule, settings.servletPath())).toList();
            this.allowed = settings.allowedIds().isEmpty() ? null : SpiffeIdMatcher.of(settings.allowedIds());
            boolean fallbackNeeded = !this.rules.isEmpty() && this.allowed == null;
            if (!fallbackNeeded && settings.unmatched() != null) {
                throw new IllegalArgumentException("spiffe.mtls.server.unmatched-requests only applies to "
                        + "spiffe.mtls.server.rules without spiffe.mtls.server.allowed-ids: remove it");
            }
        }
    }

    private static final class CompiledRule {

        private final List<PathPattern> paths;

        private final Set<String> methods;

        private final SpiffeIdMatcher allowed;

        CompiledRule(Rule rule, String servletPath) {
            if (rule.paths().isEmpty()) {
                throw new IllegalArgumentException("an mTLS authorization rule needs at least one path: " + rule);
            }
            if (rule.allowedIds().isEmpty()) {
                // Checked here for a message that names the rule; a rule never means "any SPIFFE ID" by omission.
                throw new IllegalArgumentException(
                        "an mTLS authorization rule needs at least one allowed SPIFFE ID: " + rule);
            }
            for (String path : rule.paths()) {
                if (!path.startsWith("/")) {
                    // A pattern without a leading slash would never match, leaving its paths to the fallback.
                    throw new IllegalArgumentException("the mTLS authorization rule path " + path
                            + " must start with /");
                }
                if (!servletPath.isEmpty() && (path.equals(servletPath) || path.startsWith(servletPath + "/"))) {
                    throw new IllegalArgumentException("the mTLS authorization rule path " + path + " starts with "
                            + "the servlet path " + servletPath + ": write it as in the controller mappings, without "
                            + "the servlet path, or with a wildcard first segment for another servlet below it");
                }
            }
            this.paths = rule.paths().stream().map(PathPatternParser.defaultInstance::parse).toList();
            // Spring MVC and WebFlux send HEAD to the GET handler, so a rule on GET without HEAD could be bypassed.
            this.methods = rule.methods().stream().map(method -> method.trim().toUpperCase(Locale.ROOT))
                    .flatMap(method -> method.equals("GET") ? Stream.of("GET", "HEAD") : Stream.of(method))
                    .collect(Collectors.toUnmodifiableSet());
            this.allowed = SpiffeIdMatcher.of(rule.allowedIds());
        }

        boolean matches(String method, PathContainer path) {
            return (this.methods.isEmpty() || this.methods.contains(method.toUpperCase(Locale.ROOT)))
                    && this.paths.stream().anyMatch(pattern -> pattern.matches(path));
        }
    }
}
