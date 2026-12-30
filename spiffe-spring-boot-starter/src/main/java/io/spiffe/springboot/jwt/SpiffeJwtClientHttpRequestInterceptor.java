package io.spiffe.springboot.jwt;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

import java.io.IOException;
import java.util.List;
import java.util.Objects;

/**
 * Adds "Authorization: Bearer &lt;JWT-SVID&gt;" for RestClient/RestTemplate calls whose audiences can be resolved;
 * leaves others untouched.
 * <p>
 * The audiences come from the {@link SpiffeJwtAudienceResolver}. A request that already carries an
 * {@code Authorization} header is sent as is. The JWT-SVID is fetched synchronously from the
 * {@link SpiffeIdentitySource} (usually from its cache); if that fetch fails, its exception propagates and the
 * request is not sent.
 */
public final class SpiffeJwtClientHttpRequestInterceptor implements ClientHttpRequestInterceptor {

    private final SpiffeIdentitySource source;

    private final SpiffeJwtAudienceResolver audiences;

    /**
     * Creates an interceptor that fetches JWT-SVIDs from the given source.
     *
     * @param source    the identity source issuing JWT-SVIDs
     * @param audiences the resolver picking the audiences of each request
     * @throws NullPointerException if an argument is {@code null}
     */
    public SpiffeJwtClientHttpRequestInterceptor(SpiffeIdentitySource source, SpiffeJwtAudienceResolver audiences) {
        this.source = Objects.requireNonNull(source, "source");
        this.audiences = Objects.requireNonNull(audiences, "audiences");
    }

    @Override
    public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
            throws IOException {
        List<String> audiences = this.audiences.resolve(request.getURI(),
                request.getAttributes().get(SpiffeJwtAudienceResolver.AUDIENCE_ATTRIBUTE));
        if (audiences != null && !audiences.isEmpty()
                && !request.getHeaders().containsHeader(HttpHeaders.AUTHORIZATION)) {
            String token = this.source.fetchJwtSvid(audiences.get(0), extra(audiences)).getToken();
            request.getHeaders().setBearerAuth(token);
        }
        return execution.execute(request, body);
    }

    /** The audiences after the first, as the varargs of {@code fetchJwtSvid}. */
    static String[] extra(List<String> audiences) {
        return audiences.subList(1, audiences.size()).toArray(String[]::new);
    }
}
