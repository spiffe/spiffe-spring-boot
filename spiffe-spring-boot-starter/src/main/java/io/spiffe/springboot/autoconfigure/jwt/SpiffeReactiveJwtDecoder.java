package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.jwt.SpiffeJwtDecoder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import reactor.core.publisher.Mono;

/**
 * The reactive {@link SpiffeJwtDecoder}, run on the subscribing thread: it only reads the cached bundles and computes.
 */
final class SpiffeReactiveJwtDecoder implements ReactiveJwtDecoder {

    private final SpiffeJwtDecoder decoder;

    SpiffeReactiveJwtDecoder(SpiffeJwtDecoder decoder) {
        this.decoder = decoder;
    }

    @Override
    public Mono<Jwt> decode(String token) {
        return Mono.fromCallable(() -> this.decoder.decode(token));
    }
}
