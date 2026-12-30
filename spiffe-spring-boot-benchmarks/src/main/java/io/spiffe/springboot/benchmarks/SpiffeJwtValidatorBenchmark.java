package io.spiffe.springboot.benchmarks;

import io.spiffe.springboot.core.jwt.SpiffeJwtValidator;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.svid.jwtsvid.JwtSvid;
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

import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Measures {@link SpiffeJwtValidator#validate(String)} on a token presented again and again, as a client reusing its
 * JWT-SVID does, and on a different token every call.
 */
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Fork(2)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
public class SpiffeJwtValidatorBenchmark {

    // More distinct tokens than any validated-token cache keeps, so every call is a miss.
    private static final int DISTINCT_TOKENS = 4096;

    @Param({"ES256", "RS256"})
    public String algorithm;

    private SpiffeJwtValidator validator;

    private String token;

    private String[] tokens;

    private int next;

    /**
     * Builds the validator and the tokens.
     *
     * @throws Exception if a key or token cannot be created
     */
    @Setup
    public void setUp() throws Exception {
        TokenFixture fixture = new TokenFixture(this.algorithm);
        this.validator = new SpiffeJwtValidator(fixture::bundles, Set.of(TokenFixture.AUDIENCE),
                SpiffeIdMatcher.of("spiffe://example.org"));
        this.token = fixture.mint("same");
        this.tokens = new String[DISTINCT_TOKENS];
        for (int i = 0; i < DISTINCT_TOKENS; i++) {
            this.tokens[i] = fixture.mint("t" + i);
        }
    }

    /**
     * Validates the same token on every call.
     *
     * @return the validated SVID
     * @throws Exception if validation fails
     */
    @Benchmark
    public JwtSvid sameToken() throws Exception {
        return this.validator.validate(this.token);
    }

    /**
     * Validates a different token on every call.
     *
     * @return the validated SVID
     * @throws Exception if validation fails
     */
    @Benchmark
    public JwtSvid distinctTokens() throws Exception {
        this.next = (this.next + 1) % DISTINCT_TOKENS;
        return this.validator.validate(this.tokens[this.next]);
    }
}
