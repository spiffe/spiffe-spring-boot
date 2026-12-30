package io.spiffe.springboot.autoconfigure.jwt;

import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTParser;
import io.spiffe.springboot.test.JwtMinter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SpiffeJwtRouting}: it classifies tokens exactly as a full {@code JWTParser.parse} would.
 */
class SpiffeJwtRoutingTest {

    private static final String SPIFFE_HEADER = b64("{\"alg\":\"ES256\",\"typ\":\"JWT\"}");

    private static final String PLAIN_HEADER = b64("{\"alg\":\"none\"}");

    private static final String JWE_HEADER = b64("{\"alg\":\"dir\",\"enc\":\"A128GCM\"}");

    private static final String SPIFFE_SUB = b64("{\"sub\":\"spiffe://example.org/alice\"}");

    @Test
    @DisplayName("routes like a full parse: signed and unsecured SPIFFE subjects in, everything else out")
    void sameAsFullParse() {
        JwtMinter minter = new JwtMinter("example.org");
        List<String> tokens = List.of(
                minter.mint("spiffe://example.org/alice", List.of("api"), Duration.ofMinutes(5)),
                minter.mint("SPIFFE://example.org/alice", List.of("api"), Duration.ofMinutes(5)),
                minter.mint("user@example.org", List.of("api"), Duration.ofMinutes(5)),
                SPIFFE_HEADER + "." + SPIFFE_SUB + ".c2ln",
                SPIFFE_HEADER + "." + SPIFFE_SUB + ".",
                PLAIN_HEADER + "." + SPIFFE_SUB + ".",
                PLAIN_HEADER + "." + SPIFFE_SUB + ".c2ln",
                JWE_HEADER + "." + SPIFFE_SUB + ".c2ln",
                SPIFFE_HEADER + "." + b64("{\"sub\":\"spiffe://example.org/a\",\"exp\":\"soon\"}") + ".c2ln",
                SPIFFE_HEADER + "." + b64("{\"sub\":42}") + ".c2ln",
                SPIFFE_HEADER + "." + b64("[1]") + ".c2ln",
                SPIFFE_HEADER + "." + SPIFFE_SUB,
                SPIFFE_HEADER + "." + SPIFFE_SUB + ".c2ln.extra",
                b64("{}") + "." + SPIFFE_SUB + ".c2ln",
                "!!." + SPIFFE_SUB + ".c2ln",
                "not-a-jwt",
                "");
        for (String token : tokens) {
            assertThat(SpiffeJwtRouting.claimsToBeJwtSvid(token)).as(token).isEqualTo(fullParse(token));
        }
        assertThat(SpiffeJwtRouting.claimsToBeJwtSvid(tokens.get(0))).isTrue();
        assertThat(SpiffeJwtRouting.claimsToBeJwtSvid(tokens.get(2))).isFalse();
    }

    private static boolean fullParse(String token) {
        try {
            String subject = JWTParser.parse(token).getJWTClaimsSet().getSubject();
            return subject != null && subject.regionMatches(true, 0, "spiffe://", 0, "spiffe://".length());
        } catch (Exception ex) {
            return false;
        }
    }

    private static String b64(String json) {
        return Base64URL.encode(json).toString();
    }
}
