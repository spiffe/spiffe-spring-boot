package io.spiffe.springboot.jwt;

import java.net.URI;
import java.util.List;
import java.util.Map;

/**
 * Picks the JWT-SVID audiences for an outbound call made by {@link SpiffeJwtClientHttpRequestInterceptor} or
 * {@link SpiffeJwtExchangeFilterFunction}.
 * <p>
 * The starter's resolver is {@link #fromHostMap(String, Map)}, built from {@code spiffe.jwt.client.default-audience}
 * and {@code spiffe.jwt.client.audiences}. An application replaces it by defining a bean of this type:
 *
 * <pre>{@code
 * @Bean
 * SpiffeJwtAudienceResolver audiences() {
 *     return (uri, attribute) -> uri != null && "orders.internal".equals(uri.getHost())
 *             ? List.of("spiffe://example.org/orders") : List.of();
 * }
 * }</pre>
 *
 * The resolver runs on the calling thread, which may be an event loop, so it must not block.
 */
@FunctionalInterface
public interface SpiffeJwtAudienceResolver {

    /**
     * Request attribute (RestClient .attribute(...), WebClient .attribute(...)) naming the audience for one call.
     * <p>
     * With {@link #fromHostMap(String, Map)}, a non-blank {@link String} value takes precedence over the per-host map
     * and the default audience; any other value is ignored.
     */
    String AUDIENCE_ATTRIBUTE = SpiffeJwtAudienceResolver.class.getName() + ".audience";

    /**
     * Resolves the audiences of one outbound call.
     *
     * @param uri       the request URI, may be {@code null}
     * @param attribute the value of the {@link #AUDIENCE_ATTRIBUTE} request attribute, may be {@code null}
     * @return the audiences the JWT-SVID is requested for, the first being the primary one as in
     *         {@code SpiffeIdentitySource.fetchJwtSvid(audience, extraAudiences...)}; empty (or {@code null}) to send
     *         no JWT-SVID
     */
    List<String> resolve(URI uri, Object attribute);

    /**
     * Returns the starter's resolver: the explicit request attribute, then the per-host map, then the default.
     * <p>
     * The per-host map is looked up first with {@code host:port}, then with the bare host. The port is the one written
     * in the request URI, so a {@code host:port} key only matches URIs that carry that explicit port (a URI without a
     * port never matches {@code host:443}). When nothing matches, no audience is resolved and no JWT-SVID is sent.
     *
     * @param defaultAudience the audience used when neither the request attribute nor the host map names one;
     *                        {@code null} or blank for none
     * @param byHost          the audience per target host, keyed by bare host or {@code host:port}; copied
     * @return the resolver, which resolves at most one audience per call
     * @throws NullPointerException if {@code byHost} is {@code null} or contains a {@code null} key or value
     */
    static SpiffeJwtAudienceResolver fromHostMap(String defaultAudience, Map<String, String> byHost) {
        return new HostMapAudienceResolver(defaultAudience, byHost);
    }
}
