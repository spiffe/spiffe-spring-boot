package io.spiffe.springboot.web;

import io.spiffe.bundle.BundleSource;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.test.TestPki;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SpiffePeerAuthorizationFilter} in open and enforced modes.
 */
@ExtendWith(OutputCaptureExtension.class)
class SpiffePeerAuthorizationFilterTest {

    private static final TestPki PKI = TestPki.forTrustDomain("example.org");

    private static final BundleSource<X509Bundle> BUNDLES = PKI.snapshot("spiffe://example.org/server").bundles();

    private final TestPki pki = PKI;

    private MockHttpServletResponse run(SpiffeIdMatcher allowed, String path, X509Certificate[] chain) throws Exception {
        return run(filter(SpiffeAuthorizationPolicy.allowing(allowed), SpiffeAuthorizationMode.ENFORCE), path, chain);
    }

    private static SpiffePeerAuthorizationFilter filter(SpiffeAuthorizationPolicy policy,
            SpiffeAuthorizationMode mode) {
        SpiffePeerAuthorizationFilter filter = new SpiffePeerAuthorizationFilter(policy, BUNDLES);
        filter.setExcludePaths(List.of("/actuator/**"));
        filter.setMode(mode);
        return filter;
    }

    private MockHttpServletResponse run(SpiffePeerAuthorizationFilter filter, String path, X509Certificate[] chain)
            throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
        request.setRequestURI(path);
        if (chain != null) {
            request.setAttribute("jakarta.servlet.request.X509Certificate", chain);
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        if (response.getStatus() == 200 && chain != null) {
            assertThat(request.getAttribute(SpiffePeers.ATTRIBUTE)).isInstanceOf(SpiffeId.class);
        }
        return response;
    }

    @Test
    @DisplayName("a chain that its trust domain's bundle does not verify identifies no caller, whatever it claims")
    void unverifiedChain() throws Exception {
        TestPki company = TestPki.forTrustDomain("example.org");
        X509Certificate[] forged = company.issue("spiffe://example.org/a").chain();
        assertThat(run(SpiffeIdMatcher.any(), "/x", forged).getStatus()).isEqualTo(401);
        X509Certificate[] federated = TestPki.forTrustDomain("other.org").issue("spiffe://other.org/a").chain();
        assertThat(run(SpiffeIdMatcher.any(), "/x", federated).getStatus()).as("no bundle").isEqualTo(401);
        X509Certificate[] expired = this.pki.issue("spiffe://example.org/a", Instant.now().minusSeconds(120),
                Instant.now().minusSeconds(60)).chain();
        assertThat(run(SpiffeIdMatcher.any(), "/x", expired).getStatus()).isEqualTo(401);
    }

    @Test
    @DisplayName("a verified chain stops counting once its trust domain's bundle no longer holds its authority")
    void bundleChange() throws Exception {
        AtomicReference<X509Bundle> bundle = new AtomicReference<>(PKI.bundle());
        SpiffePeerAuthorizationFilter filter = new SpiffePeerAuthorizationFilter(
                SpiffeAuthorizationPolicy.allowing(SpiffeIdMatcher.any()), trustDomain -> bundle.get());
        X509Certificate[] chain = this.pki.issue("spiffe://example.org/a").chain();
        assertThat(run(filter, "/x", chain).getStatus()).isEqualTo(200);
        assertThat(run(filter, "/x", chain).getStatus()).as("cached").isEqualTo(200);
        bundle.set(TestPki.forTrustDomain("example.org").bundle());
        assertThat(run(filter, "/x", chain).getStatus()).isEqualTo(401);
    }

    @Test
    @DisplayName("a chain sent without its intermediate first is not held against the full chain afterwards")
    void incompleteChainFirst() throws Exception {
        X509Certificate[] chain = this.pki.issueViaIntermediate("spiffe://example.org/a",
                Instant.now().plusSeconds(3600)).chain();
        SpiffePeerAuthorizationFilter filter = filter(SpiffeAuthorizationPolicy.allowing(SpiffeIdMatcher.any()),
                SpiffeAuthorizationMode.ENFORCE);
        assertThat(run(filter, "/x", new X509Certificate[] { chain[0] }).getStatus()).isEqualTo(401);
        assertThat(run(filter, "/x", chain).getStatus()).isEqualTo(200);
    }

    @Test
    @DisplayName("a verified chain stops counting once any of its certificates expires, cached or not")
    void intermediateExpires() throws Exception {
        Instant expiry = Instant.now().plusSeconds(2).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        X509Certificate[] chain = this.pki.issueViaIntermediate("spiffe://example.org/a", expiry).chain();
        SpiffePeerAuthorizationFilter filter = filter(SpiffeAuthorizationPolicy.allowing(SpiffeIdMatcher.any()),
                SpiffeAuthorizationMode.ENFORCE);
        assertThat(run(filter, "/x", chain).getStatus()).isEqualTo(200);
        Thread.sleep(Math.max(0, expiry.toEpochMilli() - System.currentTimeMillis()) + 1100);
        assertThat(run(filter, "/x", chain).getStatus()).isEqualTo(401);
    }

    @Test
    @DisplayName("an allow-list of any SPIFFE ID: records the peer, and refuses a caller without a certificate")
    void any() throws Exception {
        assertThat(run(SpiffeIdMatcher.any(), "/x", this.pki.issue("spiffe://example.org/a").chain()).getStatus())
                .isEqualTo(200);
        assertThat(run(SpiffeIdMatcher.any(), "/x", null).getStatus()).isEqualTo(401);
    }

    @Test
    @DisplayName("allow-list: 200 for listed, 403 for unlisted, 401 for no certificate, excluded paths skip")
    void enforced() throws Exception {
        SpiffeIdMatcher allowed = SpiffeIdMatcher.of("spiffe://example.org/a");
        assertThat(run(allowed, "/x", this.pki.issue("spiffe://example.org/a").chain()).getStatus()).isEqualTo(200);
        assertThat(run(allowed, "/x", this.pki.issue("spiffe://example.org/b").chain()).getStatus()).isEqualTo(403);
        assertThat(run(allowed, "/x", null).getStatus()).isEqualTo(401);
        assertThat(run(allowed, "/actuator/health", null).getStatus()).isEqualTo(200);
    }

    @Test
    @DisplayName("a path the container would normalise out of an excluded prefix is enforced, not excluded")
    void nonCanonicalPathsAreEnforced() throws Exception {
        // Tomcat dispatches /actuator/..;/admin to /admin; matching the raw URI against /actuator/** would skip the check.
        SpiffeIdMatcher allowed = SpiffeIdMatcher.of("spiffe://example.org/a");
        for (String path : List.of("/actuator/..;/admin", "/actuator/../admin", "/actuator/%2e%2e/admin",
                "/actuator/./x", "/actuator//x", "/actuator;jsessionid=1/health", "/actuator/..%2fadmin",
                "/actuator\\..\\admin")) {
            assertThat(run(allowed, path, null).getStatus()).as(path).isEqualTo(401);
        }
        assertThat(run(allowed, "/actuator/..;/admin", this.pki.issue("spiffe://example.org/a").chain()).getStatus())
                .isEqualTo(200);
    }

    @Test
    @DisplayName("audit mode lets through what the allow-list would refuse, and logs each such request")
    void audit(CapturedOutput output) throws Exception {
        SpiffePeerAuthorizationFilter filter = filter(
                SpiffeAuthorizationPolicy.allowing(SpiffeIdMatcher.of("spiffe://example.org/a")),
                SpiffeAuthorizationMode.AUDIT);

        assertThat(run(filter, "/orders", this.pki.issue("spiffe://example.org/b").chain()).getStatus()).isEqualTo(200);
        assertThat(output).contains("SPIFFE audit: GET /orders would be refused (403")
                .contains("spiffe://example.org/b is not allowed");

        assertThat(run(filter, "/orders", null).getStatus()).isEqualTo(200);
        assertThat(output).contains("SPIFFE audit: GET /orders would be refused (401");
    }

    @Test
    @DisplayName("audit mode logs nothing for an allowed caller or an excluded path")
    void auditIsQuietWhenAllowed(CapturedOutput output) throws Exception {
        SpiffePeerAuthorizationFilter filter = filter(
                SpiffeAuthorizationPolicy.allowing(SpiffeIdMatcher.of("spiffe://example.org/a")),
                SpiffeAuthorizationMode.AUDIT);

        assertThat(run(filter, "/orders", this.pki.issue("spiffe://example.org/a").chain()).getStatus()).isEqualTo(200);
        assertThat(run(filter, "/actuator/health", null).getStatus()).isEqualTo(200);
        assertThat(output).doesNotContain("SPIFFE audit");
    }

    @Test
    @DisplayName("canonical paths are recognised as such")
    void canonicalPaths() {
        assertThat(SpiffePeers.isCanonical("/")).isTrue();
        assertThat(SpiffePeers.isCanonical("/actuator/health/liveness")).isTrue();
        assertThat(SpiffePeers.isCanonical("/files/v1.2/a..b")).isTrue();
        assertThat(SpiffePeers.isCanonical("")).isFalse();
        assertThat(SpiffePeers.isCanonical("actuator")).isFalse();
        assertThat(SpiffePeers.isExcluded("/actuator/..;/admin", List.of("/actuator/**"))).isFalse();
        assertThat(SpiffePeers.isExcluded("/actuator/health", List.of("/actuator/**"))).isTrue();
    }

    private MockHttpServletResponse run(SpiffeAuthorizationPolicy policy, String method, String path,
            X509Certificate[] chain) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setRequestURI(path);
        if (chain != null) {
            request.setAttribute("jakarta.servlet.request.X509Certificate", chain);
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter(policy, SpiffeAuthorizationMode.ENFORCE).doFilter(request, response, new MockFilterChain());
        return response;
    }

    @Test
    @DisplayName("a custom policy sees the peer, the method and the path; a refusal is 403, or 401 without a peer")
    void customPolicy() throws Exception {
        List<SpiffeAuthorizationPolicy.Request> asked = new java.util.ArrayList<>();
        SpiffeAuthorizationPolicy readOnly = request -> {
            asked.add(request);
            return "GET".equals(request.method()) ? SpiffeAuthorizationPolicy.Decision.allow()
                    : SpiffeAuthorizationPolicy.Decision.deny("read only");
        };
        X509Certificate[] alice = this.pki.issue("spiffe://example.org/a").chain();

        assertThat(run(readOnly, "GET", "/orders/1", alice).getStatus()).isEqualTo(200);
        MockHttpServletResponse refused = run(readOnly, "DELETE", "/orders/1", alice);
        assertThat(refused.getStatus()).isEqualTo(403);
        assertThat(refused.getErrorMessage()).as("the reason is not for the caller").isNull();
        assertThat(run(readOnly, "DELETE", "/orders/1", null).getStatus()).isEqualTo(401);
        assertThat(asked).containsExactly(
                new SpiffeAuthorizationPolicy.Request(SpiffeId.parse("spiffe://example.org/a"), "GET", "/orders/1"),
                new SpiffeAuthorizationPolicy.Request(SpiffeId.parse("spiffe://example.org/a"), "DELETE", "/orders/1"),
                new SpiffeAuthorizationPolicy.Request(null, "DELETE", "/orders/1"));
    }

    @Test
    @DisplayName("an excluded path is not put to the policy, and a policy that answers nothing has not allowed the request")
    void excludedPathsAndMissingDecisions() throws Exception {
        SpiffeAuthorizationPolicy silent = request -> null;

        assertThat(run(silent, "GET", "/actuator/health", null).getStatus()).isEqualTo(200);
        assertThat(run(silent, "GET", "/orders/1", this.pki.issue("spiffe://example.org/a").chain()).getStatus())
                .isEqualTo(403);
    }

    @Test
    @DisplayName("the policy gets the path without Spring MVC's servlet path, written as Spring MVC encodes it, or 400")
    void servletPath() throws Exception {
        List<String> asked = new java.util.ArrayList<>();
        SpiffePeerAuthorizationFilter filter = new SpiffePeerAuthorizationFilter(request -> {
            asked.add(request.path());
            return SpiffeAuthorizationPolicy.Decision.allow();
        }, BUNDLES);
        filter.setServletPath("/caf\u00e9");
        assertThat(servletRequest(filter, "/caf%C3%A9/admin")).isEqualTo(200);
        assertThat(servletRequest(filter, "/caf%C3%A9")).isEqualTo(200);
        for (String uri : List.of("/caf%c3%a9/admin", "/caf%C3%A9;v=1/admin", "/caf%C3%A9x/admin")) {
            assertThat(servletRequest(filter, uri)).as(uri).isEqualTo(400);
        }
        assertThat(asked).containsExactly("/admin", "");
    }

    private static int servletRequest(SpiffePeerAuthorizationFilter filter, String uri) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", uri);
        request.setServletPath("/caf\u00e9");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        return response.getStatus();
    }
}
