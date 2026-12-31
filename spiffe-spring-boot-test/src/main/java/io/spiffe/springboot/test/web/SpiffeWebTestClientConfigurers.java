package io.spiffe.springboot.test.web;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.test.identity.internal.TestTrustDomain;
import io.spiffe.springboot.web.SpiffePeers;
import org.springframework.http.client.reactive.ClientHttpConnector;
import org.springframework.http.server.reactive.SslInfo;
import org.springframework.test.web.reactive.server.MockServerConfigurer;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.test.web.reactive.server.WebTestClientConfigurer;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.adapter.WebHttpHandlerBuilder;

import java.security.cert.X509Certificate;
import java.util.Objects;

/**
 * WebTestClient configurers that make exchanges come from a SPIFFE workload.
 * <p>
 * A WebTestClient bound to an application context, a controller or a router function performs no TLS handshake, so
 * a test cannot present a client certificate the usual way; these configurers put one where the server would.
 */
public final class SpiffeWebTestClientConfigurers {

    private SpiffeWebTestClientConfigurers() {
    }

    /**
     * Makes every exchange of the client come from the workload with the given SPIFFE ID, as if it had presented its
     * X.509-SVID over mutual TLS.
     * <p>
     * Adds a first web filter that sets the request's {@link SslInfo} to a certificate chain whose leaf carries
     * {@code spiffeId}, issued by the same throwaway trust domain as
     * {@link io.spiffe.springboot.test.autoconfigure.AutoConfigureSpiffe @AutoConfigureSpiffe}'s identity, and the
     * {@link SpiffePeers#ATTRIBUTE} exchange attribute to the SPIFFE ID. The peer web filter, its allow-list and rules,
     * {@code @SpiffePeer} and Spring Security's X.509 authentication then all see that caller. Apply it with
     * {@code mutateWith}, or with {@code apply} when binding the client:
     *
     * <pre>{@code
     * client.mutateWith(spiffePeer("spiffe://example.org/ns/shop/sa/billing"))
     *         .get().uri("/orders").exchange()
     *         .expectStatus().isOk();
     * }</pre>
     * <p>
     * A client bound to a running server ({@code bindToServer}) goes through a real TLS handshake instead, which
     * this configurer cannot change: it then throws {@link IllegalStateException}.
     *
     * @param spiffeId the caller's SPIFFE ID
     * @return the configurer
     * @throws NullPointerException                           if {@code spiffeId} is {@code null}
     * @throws io.spiffe.exception.InvalidSpiffeIdException if {@code spiffeId} is not a valid SPIFFE ID
     */
    public static SpiffePeerConfigurer spiffePeer(String spiffeId) {
        return spiffePeer(SpiffeId.parse(Objects.requireNonNull(spiffeId, "spiffeId")));
    }

    /**
     * Makes every exchange of the client come from the workload with the given SPIFFE ID; see
     * {@link #spiffePeer(String)}.
     *
     * @param spiffeId the caller's SPIFFE ID
     * @return the configurer
     * @throws NullPointerException if {@code spiffeId} is {@code null}
     */
    public static SpiffePeerConfigurer spiffePeer(SpiffeId spiffeId) {
        return new SpiffePeerConfigurer(Objects.requireNonNull(spiffeId, "spiffeId"));
    }

    /**
     * Adds the web filter that presents a SPIFFE caller; created by {@link #spiffePeer(String)}.
     */
    public static final class SpiffePeerConfigurer implements WebTestClientConfigurer, MockServerConfigurer {

        private final SpiffeId spiffeId;

        private SpiffePeerConfigurer(SpiffeId spiffeId) {
            this.spiffeId = spiffeId;
        }

        /**
         * Adds the filter to a client that is bound to an application, a controller or a router function.
         *
         * @param builder            the client's builder
         * @param httpHandlerBuilder the builder of the server-side handler, {@code null} for a live server
         * @param connector          the client's connector
         * @throws IllegalStateException if the client is bound to a live server
         */
        @Override
        public void afterConfigurerAdded(WebTestClient.Builder builder, WebHttpHandlerBuilder httpHandlerBuilder,
                ClientHttpConnector connector) {
            if (httpHandlerBuilder == null) {
                throw new IllegalStateException("spiffePeer(...) needs a WebTestClient bound to an application "
                        + "context, a controller or a router function; a live server needs a real X.509-SVID");
            }
            beforeServerCreated(httpHandlerBuilder);
        }

        @Override
        public void beforeServerCreated(WebHttpHandlerBuilder builder) {
            builder.filters(filters -> filters.add(0, filter()));
        }

        private WebFilter filter() {
            X509Certificate[] chain = TestTrustDomain.of(this.spiffeId.getTrustDomain()).peerChain(this.spiffeId);
            SslInfo ssl = new SslInfo() {
                @Override
                public String getSessionId() {
                    return "spiffe-test";
                }

                @Override
                public X509Certificate[] getPeerCertificates() {
                    return chain.clone();
                }
            };
            return (exchange, next) -> {
                exchange.getAttributes().put(SpiffePeers.ATTRIBUTE, this.spiffeId);
                return next.filter(exchange.mutate().request(request -> request.sslInfo(ssl)).build());
            };
        }
    }
}
