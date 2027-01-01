package io.spiffe.springboot.jwt;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Objects;

/**
 * Adds "Authorization: Bearer &lt;JWT-SVID&gt;" for RestClient/RestTemplate calls whose audiences can be resolved;
 * leaves others untouched.
 * <p>
 * The audiences come from the {@link SpiffeJwtAudienceResolver}. A request that already carries an
 * {@code Authorization} header is sent as is. A JWT-SVID is a bearer token, so unless plain HTTP is allowed, a
 * request that would carry one over anything but HTTPS fails with an {@link IllegalStateException}. The JWT-SVID is
 * fetched synchronously from the {@link SpiffeIdentitySource} (usually from its cache); if that fetch fails, its
 * exception propagates and the request is not sent.
 */
public final class SpiffeJwtClientHttpRequestInterceptor implements ClientHttpRequestInterceptor {

    private final SpiffeIdentitySource source;

    private final SpiffeJwtAudienceResolver audiences;

    private final boolean allowPlainHttp;

    /**
     * Creates an interceptor that fetches JWT-SVIDs from the given source and sends them over HTTPS only.
     *
     * @param source    the identity source issuing JWT-SVIDs
     * @param audiences the resolver picking the audiences of each request
     * @throws NullPointerException if an argument is {@code null}
     */
    public SpiffeJwtClientHttpRequestInterceptor(SpiffeIdentitySource source, SpiffeJwtAudienceResolver audiences) {
        this(source, audiences, false);
    }

    /**
     * Creates an interceptor that fetches JWT-SVIDs from the given source.
     *
     * @param source         the identity source issuing JWT-SVIDs
     * @param audiences      the resolver picking the audiences of each request
     * @param allowPlainHttp whether a JWT-SVID may be sent without TLS, such as to a proxy on the same host
     * @throws NullPointerException if an argument is {@code null}
     */
    public SpiffeJwtClientHttpRequestInterceptor(SpiffeIdentitySource source, SpiffeJwtAudienceResolver audiences,
            boolean allowPlainHttp) {
        this.source = Objects.requireNonNull(source, "source");
        this.audiences = Objects.requireNonNull(audiences, "audiences");
        this.allowPlainHttp = allowPlainHttp;
    }

    @Override
    public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
            throws IOException {
        List<String> audiences = this.audiences.resolve(request.getURI(),
                request.getAttributes().get(SpiffeJwtAudienceResolver.AUDIENCE_ATTRIBUTE));
        if (audiences != null && !audiences.isEmpty()
                && !request.getHeaders().containsHeader(HttpHeaders.AUTHORIZATION)) {
            requireHttps(request.getURI(), this.allowPlainHttp);
            String token = this.source.fetchJwtSvid(audiences.get(0), extra(audiences)).getToken();
            request.getHeaders().setBearerAuth(token);
        }
        return execution.execute(request, body);
    }

    /** Refuses to send a JWT-SVID where others could read and replay it. */
    static void requireHttps(URI uri, boolean allowPlainHttp) {
        if (!allowPlainHttp && !"https".equalsIgnoreCase(uri.getScheme())) {
            throw new IllegalStateException("refusing to send a JWT-SVID to " + uri.getScheme() + "://" + uri.getHost()
                    + ", which is not HTTPS: use HTTPS, or set spiffe.jwt.client.allow-plain-http=true if nobody else"
                    + " can read that connection");
        }
    }

    /** The audiences after the first, as the varargs of {@code fetchJwtSvid}. */
    static String[] extra(List<String> audiences) {
        return audiences.subList(1, audiences.size()).toArray(String[]::new);
    }
}
