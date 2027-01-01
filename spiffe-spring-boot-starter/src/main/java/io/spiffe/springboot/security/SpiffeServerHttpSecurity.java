package io.spiffe.springboot.security;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.web.SpiffePeerWebFilter;
import io.spiffe.springboot.web.SpiffePeers;
import org.springframework.http.server.reactive.SslInfo;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.server.authentication.ReactivePreAuthenticatedAuthenticationManager;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.function.Function;

/**
 * Authenticates mTLS callers by their SPIFFE ID in a WebFlux security chain: the reactive counterpart of
 * {@link SpiffeHttpConfigurer}.
 *
 * <pre>{@code
 * @Bean
 * SecurityWebFilterChain security(ServerHttpSecurity http) {
 *     return http
 *         .x509(SpiffeServerHttpSecurity.spiffeX509())
 *         .authorizeExchange(exchanges -> exchanges.anyExchange().authenticated())
 *         .build();
 * }
 * }</pre>
 *
 * The principal name is the caller's SPIFFE ID and the caller is granted
 * {@value SpiffeHttpConfigurer#DEFAULT_AUTHORITY} unless a mapping is given. No user store is consulted and no
 * {@code ReactiveUserDetailsService} bean is added to the application. Only a caller that {@link SpiffePeerWebFilter}
 * has recorded on the exchange is authenticated, so nobody is when that filter does not run, as with
 * {@code spiffe.enabled=false}; see {@link SpiffeHttpConfigurer}. Any other request goes on unauthenticated, to the
 * chain's other authentication mechanisms and authorization rules.
 */
public final class SpiffeServerHttpSecurity {

    private SpiffeServerHttpSecurity() {
    }

    /**
     * Returns the customizer for {@code http.x509(...)}, granting {@value SpiffeHttpConfigurer#DEFAULT_AUTHORITY}.
     *
     * @return the X.509 customizer
     */
    public static Customizer<ServerHttpSecurity.X509Spec> spiffeX509() {
        return spiffeX509(SpiffeWorkloadUsers.fixed(SpiffeHttpConfigurer.DEFAULT_AUTHORITY));
    }

    /**
     * Returns the customizer for {@code http.x509(...)}, deriving each workload's authorities from its SPIFFE ID.
     *
     * @param authorities the mapping, called on each authentication with the caller's SPIFFE ID
     * @return the X.509 customizer
     */
    public static Customizer<ServerHttpSecurity.X509Spec> spiffeX509(
            Function<SpiffeId, Collection<? extends GrantedAuthority>> authorities) {
        return x509 -> x509.serverAuthenticationConverter(SpiffeServerHttpSecurity::recorded)
                .authenticationManager(new ReactivePreAuthenticatedAuthenticationManager(
                        spiffeId -> Mono.just(SpiffeWorkloadUsers.user(spiffeId, authorities))));
    }

    // Without a caller the peer filter recorded, the request goes on unauthenticated, as on the servlet side.
    private static Mono<Authentication> recorded(ServerWebExchange exchange) {
        Object peer = exchange.getAttribute(SpiffePeers.ATTRIBUTE);
        SslInfo ssl = exchange.getRequest().getSslInfo();
        X509Certificate[] chain = (ssl != null) ? ssl.getPeerCertificates() : null;
        if (peer == null || chain == null || chain.length == 0) {
            return Mono.empty();
        }
        return Mono.just(new PreAuthenticatedAuthenticationToken(peer.toString(), chain[0]));
    }
}
