package io.spiffe.springboot.web;

import io.spiffe.spiffeid.SpiffeId;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.SslInfo;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BooleanSupplier;

/**
 * Reactive twin of SpiffePeerAuthorizationFilter.
 * <p>
 * The SPIFFE ID is read from the leaf of the peer certificate chain in the request's {@link SslInfo}, and stored under
 * {@link SpiffePeers#ATTRIBUTE} in the exchange attributes. The chain itself is not verified here; that is the job of
 * the TLS layer. Then:
 * <ul>
 * <li>if the path within the application matches one of the exclude paths (Ant-style patterns), the exchange proceeds
 * and the {@link SpiffeAuthorizationPolicy} is not asked. As in the servlet filter, exclusion only applies to a raw
 * path that is already canonical;</li>
 * <li>if the policy allows the request, the exchange proceeds;</li>
 * <li>if the policy refuses it and the caller presented no X.509-SVID (no TLS, no client certificate, or a leaf
 * without exactly one valid {@code spiffe://} URI SAN), the response is completed with HTTP 401 Unauthorized and an
 * empty body;</li>
 * <li>if the policy refuses a caller that has a SPIFFE ID, the response is completed with HTTP 403 Forbidden and an
 * empty body.</li>
 * </ul>
 * In {@link SpiffeAuthorizationMode#AUDIT audit} mode nothing is refused: an exchange that would get a 401 or a 403 is
 * logged at WARN, at most once a minute per caller, then proceeds. {@link SpiffePeerDenialListener}s hear of every
 * refusal, enforced or audited.
 *
 * @see SpiffePeerAuthorizationFilter
 */
public final class SpiffePeerWebFilter implements WebFilter {

    private final SpiffePeerEnforcement enforcement;

    private volatile BooleanSupplier trusted = () -> true;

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
    public SpiffePeerWebFilter(SpiffeAuthorizationPolicy policy) {
        this.enforcement = new SpiffePeerEnforcement(policy);
    }

    /**
     * Sets the paths that skip enforcement; none by default.
     *
     * @param excludePaths Ant-style path patterns, relative to the application context path, that skip enforcement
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

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        SslInfo ssl = exchange.getRequest().getSslInfo();
        Optional<SpiffeId> peer = ssl != null && this.trusted.getAsBoolean()
                ? SpiffePeers.fromChain(ssl.getPeerCertificates()) : Optional.empty();
        peer.ifPresent(id -> exchange.getAttributes().put(SpiffePeers.ATTRIBUTE, id));
        String path = exchange.getRequest().getPath().pathWithinApplication().value();
        // The whole path, context path included, is reported, as the servlet filter does.
        SpiffePeerEnforcement.Refusal refusal = this.enforcement.check(peer.orElse(null),
                exchange.getRequest().getMethod().name(), path, path, exchange.getRequest().getPath().value());
        if (refusal == null) {
            return chain.filter(exchange);
        }
        exchange.getResponse().setStatusCode(HttpStatus.valueOf(refusal.status()));
        return exchange.getResponse().setComplete();
    }
}
