package io.spiffe.springboot.test.web;

import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.test.identity.internal.TestTrustDomain;
import io.spiffe.springboot.web.SpiffePeers;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import java.util.Objects;

/**
 * MockMvc request post-processors that make a request come from a SPIFFE workload.
 * <p>
 * MockMvc performs no TLS handshake, so a test cannot present a client certificate the usual way; these
 * post-processors put one where the servlet container would.
 */
public final class SpiffeMockMvcRequestPostProcessors {

    private static final String CERTIFICATE_ATTRIBUTE = "jakarta.servlet.request.X509Certificate";

    private SpiffeMockMvcRequestPostProcessors() {
    }

    /**
     * Makes the request come from the workload with the given SPIFFE ID, as if it had presented its X.509-SVID over
     * mutual TLS.
     * <p>
     * Sets the {@code jakarta.servlet.request.X509Certificate} request attribute to a certificate chain whose leaf
     * carries {@code spiffeId}, issued by the same throwaway trust domain as
     * {@link io.spiffe.springboot.test.autoconfigure.AutoConfigureSpiffe @AutoConfigureSpiffe}'s identity, and
     * {@link SpiffePeers#ATTRIBUTE} to the SPIFFE ID. The peer authorization filter, its allow-list and rules,
     * {@code @SpiffePeer} and Spring Security's X.509 authentication then all see that caller. A request without this
     * post-processor has no client certificate.
     *
     * <pre>{@code
     * mvc.perform(get("/orders").with(spiffePeer("spiffe://example.org/ns/shop/sa/billing")))
     *         .andExpect(status().isOk());
     * }</pre>
     *
     * @param spiffeId the caller's SPIFFE ID
     * @return the post-processor
     * @throws NullPointerException                           if {@code spiffeId} is {@code null}
     * @throws io.spiffe.exception.InvalidSpiffeIdException if {@code spiffeId} is not a valid SPIFFE ID
     */
    public static RequestPostProcessor spiffePeer(String spiffeId) {
        return spiffePeer(SpiffeId.parse(Objects.requireNonNull(spiffeId, "spiffeId")));
    }

    /**
     * Makes the request come from the workload with the given SPIFFE ID; see {@link #spiffePeer(String)}.
     *
     * @param spiffeId the caller's SPIFFE ID
     * @return the post-processor
     * @throws NullPointerException if {@code spiffeId} is {@code null}
     */
    public static RequestPostProcessor spiffePeer(SpiffeId spiffeId) {
        Objects.requireNonNull(spiffeId, "spiffeId");
        TestTrustDomain trustDomain = TestTrustDomain.of(spiffeId.getTrustDomain());
        return request -> {
            request.setAttribute(CERTIFICATE_ATTRIBUTE, trustDomain.peerChain(spiffeId));
            request.setAttribute(SpiffePeers.ATTRIBUTE, spiffeId);
            return request;
        };
    }
}
