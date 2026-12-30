package io.spiffe.springboot.jwt;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import org.springframework.http.HttpHeaders;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.List;
import java.util.Objects;

/**
 * WebClient twin of SpiffeJwtClientHttpRequestInterceptor.
 * <p>
 * Adds {@code Authorization: Bearer <JWT-SVID>} to requests whose audiences {@link SpiffeJwtAudienceResolver} resolves
 * and that carry no {@code Authorization} header yet; other requests pass through untouched. A cached JWT-SVID is used
 * on the subscribing thread; otherwise it is fetched on the bounded-elastic scheduler, since a cache miss is a blocking
 * call to the identity source. If the fetch fails, the returned {@link Mono} errors and the request is not sent.
 */
public final class SpiffeJwtExchangeFilterFunction implements ExchangeFilterFunction {

    private final SpiffeIdentitySource source;

    private final SpiffeJwtAudienceResolver audiences;

    /**
     * Creates a filter that fetches JWT-SVIDs from the given source.
     *
     * @param source    the identity source issuing JWT-SVIDs
     * @param audiences the resolver picking the audiences of each request
     * @throws NullPointerException if an argument is {@code null}
     */
    public SpiffeJwtExchangeFilterFunction(SpiffeIdentitySource source, SpiffeJwtAudienceResolver audiences) {
        this.source = Objects.requireNonNull(source, "source");
        this.audiences = Objects.requireNonNull(audiences, "audiences");
    }

    @Override
    public Mono<ClientResponse> filter(ClientRequest request, ExchangeFunction next) {
        List<String> audiences = this.audiences.resolve(request.url(),
                request.attribute(SpiffeJwtAudienceResolver.AUDIENCE_ATTRIBUTE).orElse(null));
        if (audiences == null || audiences.isEmpty() || request.headers().containsHeader(HttpHeaders.AUTHORIZATION)) {
            return next.exchange(request);
        }
        String audience = audiences.get(0);
        String[] extra = SpiffeJwtClientHttpRequestInterceptor.extra(audiences);
        // A cached token needs no thread hop; only a miss, which is a blocking gRPC call, goes to bounded-elastic.
        Mono<String> bearer = Mono.defer(() -> this.source.cachedJwtSvid(audience, extra)
                .map(svid -> Mono.just(svid.getToken()))
                .orElseGet(() -> Mono.fromCallable(() -> this.source.fetchJwtSvid(audience, extra).getToken())
                        .subscribeOn(Schedulers.boundedElastic())));
        return bearer.flatMap(token -> next.exchange(ClientRequest.from(request)
                .headers(h -> h.setBearerAuth(token)).build()));
    }
}
