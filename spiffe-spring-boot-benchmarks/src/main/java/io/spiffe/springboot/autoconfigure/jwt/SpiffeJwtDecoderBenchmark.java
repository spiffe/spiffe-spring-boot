package io.spiffe.springboot.autoconfigure.jwt;

import io.spiffe.springboot.benchmarks.TokenFixture;
import io.spiffe.springboot.core.jwt.SpiffeJwtValidator;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.jwt.SpiffeJwtDecoder;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Param;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;

import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Measures the Spring Security decoders on a JWT-SVID presented again and again: the plain decoder, the routing
 * decoder placed in front of an identity provider's, the reactive decoder, blocked on, and the routing decision alone.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Fork(2)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class SpiffeJwtDecoderBenchmark {

    @Param({"ES256", "RS256"})
    public String algorithm;

    private SpiffeJwtDecoder decoder;

    private JwtDecoder routing;

    private ReactiveJwtDecoder reactive;

    private String token;

    /**
     * Builds the decoders and the token.
     *
     * @throws Exception if a key or token cannot be created
     */
    @Setup
    public void setUp() throws Exception {
        TokenFixture fixture = new TokenFixture(this.algorithm);
        SpiffeJwtValidator validator = new SpiffeJwtValidator(fixture::bundles, Set.of(TokenFixture.AUDIENCE),
                SpiffeIdMatcher.of("spiffe://example.org"));
        this.decoder = new SpiffeJwtDecoder(validator);
        this.routing = new SpiffeRoutingJwtDecoder(this.decoder, token -> {
            throw new BadJwtException("not for the identity provider");
        });
        this.reactive = new SpiffeReactiveJwtDecoder(new SpiffeJwtDecoder(validator));
        this.token = fixture.mint("same");
    }

    /**
     * Decodes with the plain SPIFFE decoder.
     *
     * @return the decoded token
     */
    @Benchmark
    public Jwt decode() {
        return this.decoder.decode(this.token);
    }

    /**
     * Decodes through the routing decoder.
     *
     * @return the decoded token
     */
    @Benchmark
    public Jwt routedDecode() {
        return this.routing.decode(this.token);
    }

    /**
     * Decodes with the reactive decoder and blocks for the result.
     *
     * @return the decoded token
     */
    @Benchmark
    public Jwt reactiveDecode() {
        return this.reactive.decode(this.token).block();
    }

    /**
     * Decides only which decoder the token goes to.
     *
     * @return whether the token claims to be a JWT-SVID
     */
    @Benchmark
    public boolean routingDecision() {
        return SpiffeJwtRouting.claimsToBeJwtSvid(this.token);
    }
}
