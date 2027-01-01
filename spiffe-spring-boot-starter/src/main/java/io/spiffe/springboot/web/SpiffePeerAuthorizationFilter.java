package io.spiffe.springboot.web;

import io.spiffe.spiffeid.SpiffeId;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BooleanSupplier;

/**
 * Records the mTLS caller's SPIFFE ID on the request and asks the {@link SpiffeAuthorizationPolicy} whether the
 * request may proceed.
 * <p>
 * The SPIFFE ID is read from the leaf of the client certificate chain found in the
 * {@code jakarta.servlet.request.X509Certificate} request attribute, and stored under {@link SpiffePeers#ATTRIBUTE}.
 * The chain itself is not verified here; that is the job of the TLS layer. Then:
 * <ul>
 * <li>if the request is for Spring MVC's {@code DispatcherServlet} and its URI does not start with the
 * {@linkplain #setServletPath servlet path} as Spring MVC encodes it (such as {@code /%61pi/x} or {@code /api;v=1/x}
 * for {@code /api}), the response is an HTTP 400 Bad Request error: Spring MVC could not dispatch it either;</li>
 * <li>if the request path, without the context path, matches one of the exclude paths (Ant-style patterns), the
 * request proceeds and the policy is not asked. Exclusion only applies
 * to a raw path that is already canonical (no {@code .}/{@code ..} segments, {@code ;} parameters, {@code %} escapes,
 * empty segments or backslashes), so a path the container would normalise elsewhere, such as
 * {@code /actuator/..;/admin}, is enforced;</li>
 * <li>if the policy, which gets that path without the servlet path, allows the request, it proceeds. With the
 * starter's policy and neither an allow-list nor a rule configured, that is every request;</li>
 * <li>if the policy refuses it and the caller presented no X.509-SVID (no client certificate, or a leaf without
 * exactly one valid {@code spiffe://} URI SAN), the response is an HTTP 401 Unauthorized error;</li>
 * <li>if the policy refuses a caller that has a SPIFFE ID, the response is an HTTP 403 Forbidden error.</li>
 * </ul>
 * In {@link SpiffeAuthorizationMode#AUDIT audit} mode nothing is refused: a request that would get a 401 or a 403 is
 * logged at WARN with its method, path and reason, at most once a minute per caller, then proceeds.
 * {@link SpiffePeerDenialListener}s hear of every refusal, enforced or audited.
 */
public final class SpiffePeerAuthorizationFilter extends OncePerRequestFilter {

    private static final String CERTIFICATE_ATTRIBUTE = "jakarta.servlet.request.X509Certificate";

    private final SpiffePeerEnforcement enforcement;

    private volatile BooleanSupplier trusted = () -> true;

    private volatile String servletPath = "";

    private volatile String encodedServletPath = "";

    /**
     * Creates a filter that enforces the given policy on every request, with no excluded path.
     * <p>
     * Use {@link SpiffeAuthorizationPolicy#allowing(io.spiffe.springboot.core.tls.SpiffeIdMatcher)} for a single
     * allow-list, {@link #setExcludePaths(List)} to skip some paths and {@link #setMode(SpiffeAuthorizationMode)} to
     * only audit refusals.
     *
     * @param policy decides on every request that is not excluded
     * @throws NullPointerException if {@code policy} is null
     */
    public SpiffePeerAuthorizationFilter(SpiffeAuthorizationPolicy policy) {
        this.enforcement = new SpiffePeerEnforcement(policy);
    }

    /**
     * Sets the paths that skip enforcement; none by default.
     *
     * @param excludePaths Ant-style path patterns that skip enforcement, matched against the request path without the
     *                     context path but with the servlet path, such as {@code /api/actuator/health/**}
     * @throws NullPointerException if {@code excludePaths} or one of its elements is {@code null}
     */
    public void setExcludePaths(List<String> excludePaths) {
        this.enforcement.setExcludePaths(excludePaths);
    }

    /**
     * Sets what the filter does with a request the policy refuses; {@link SpiffeAuthorizationMode#ENFORCE} by default.
     *
     * @param mode {@link SpiffeAuthorizationMode#ENFORCE} to refuse the request, {@link SpiffeAuthorizationMode#AUDIT}
     *             to let it through and log it at WARN at most once a minute per caller
     * @throws NullPointerException if {@code mode} is null
     */
    public void setMode(SpiffeAuthorizationMode mode) {
        this.enforcement.setMode(mode);
    }

    /**
     * Sets who is told about each refused request. The auto-configuration passes every
     * {@link SpiffePeerDenialListener} bean.
     *
     * @param denialListeners the listeners, called in order
     */
    public void setDenialListeners(List<SpiffePeerDenialListener> denialListeners) {
        this.enforcement.setDenialListeners(denialListeners);
    }

    /**
     * Sets whether client certificates may identify callers; they always may by default.
     * <p>
     * While {@code trusted} returns {@code false}, the filter reads no client certificate: every request is treated
     * as coming from a caller without an X.509-SVID. The auto-configuration passes a supplier that turns {@code false}
     * when a server asks for client certificates without verifying them with a SPIFFE bundle.
     *
     * @param trusted whether client certificates may identify callers, asked on every request
     * @throws NullPointerException if {@code trusted} is null
     */
    public void setClientCertificatesTrusted(BooleanSupplier trusted) {
        this.trusted = Objects.requireNonNull(trusted, "trusted");
    }

    /**
     * Sets the path Spring MVC's {@code DispatcherServlet} is mapped to (the prefix of Spring Boot's
     * {@code DispatcherServletPath}, such as {@code spring.mvc.servlet.path}), which is not part of the paths its
     * controllers and the policy use. The excluded paths include it.
     *
     * @param servletPath the servlet path, such as {@code /api}; empty for the root, which is the default
     * @throws NullPointerException if {@code servletPath} is null
     */
    public void setServletPath(String servletPath) {
        this.encodedServletPath = UriUtils.encodePath(Objects.requireNonNull(servletPath, "servletPath"),
                StandardCharsets.UTF_8);
        this.servletPath = servletPath;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Optional<SpiffeId> peer = this.trusted.getAsBoolean()
                ? SpiffePeers.fromChain(request.getAttribute(CERTIFICATE_ATTRIBUTE)) : Optional.empty();
        peer.ifPresent(id -> request.setAttribute(SpiffePeers.ATTRIBUTE, id));
        String applicationPath = request.getRequestURI().substring(request.getContextPath().length());
        String path = applicationPath;
        // Only for Spring MVC's servlet, which drops its prefix as encoded here: other servlets' paths keep theirs.
        if (!this.servletPath.isEmpty() && this.servletPath.equals(request.getServletPath())) {
            String prefix = this.encodedServletPath;
            if (!applicationPath.equals(prefix) && !applicationPath.startsWith(prefix + "/")) {
                response.sendError(HttpServletResponse.SC_BAD_REQUEST, "the request path is not in canonical form");
                return;
            }
            path = applicationPath.substring(prefix.length());
        }
        SpiffePeerEnforcement.Refusal refusal = this.enforcement.check(peer.orElse(null), request.getMethod(),
                applicationPath, path, request.getRequestURI());
        if (refusal == null) {
            chain.doFilter(request, response);
            return;
        }
        response.sendError(refusal.status());
    }
}
