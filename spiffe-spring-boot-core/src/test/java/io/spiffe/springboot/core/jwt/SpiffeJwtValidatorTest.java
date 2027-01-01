package io.spiffe.springboot.core.jwt;

import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.springboot.core.tls.SpiffeIdMatcher;
import io.spiffe.springboot.test.JwtMinter;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests for {@link SpiffeJwtValidator}.
 */
class SpiffeJwtValidatorTest {

    private static final String ALICE = "spiffe://example.org/alice";

    private final JwtMinter minter = new JwtMinter("example.org");

    private final JwtBundleSet bundles = JwtBundleSet.of(List.of(this.minter.bundle()));

    @Test
    @DisplayName("accepts a valid token, including one without iat")
    void valid() throws Exception {
        SpiffeJwtValidator validator = new SpiffeJwtValidator(() -> this.bundles, Set.of("api"), SpiffeIdMatcher.any());
        assertThat(validator.validate(this.minter.mint(ALICE, List.of("api"), Duration.ofMinutes(5))).getSpiffeId())
                .hasToString(ALICE);
        assertThat(validator.validate(this.minter.mint(ALICE, List.of("api"), Instant.now().plusSeconds(60), false))
                .getSpiffeId()).hasToString(ALICE);
    }

    @Test
    @DisplayName("rejects wrong audience, expiry, unknown signer and disallowed subject")
    void rejects() {
        SpiffeJwtValidator validator = new SpiffeJwtValidator(() -> this.bundles, Set.of("api"),
                SpiffeIdMatcher.of("spiffe://example.org/bob"));
        SpiffeJwtValidator open = new SpiffeJwtValidator(() -> this.bundles, Set.of("api"), SpiffeIdMatcher.any());
        assertThatThrownBy(() -> open.validate(this.minter.mint(ALICE, List.of("other"), Duration.ofMinutes(5))))
                .isInstanceOf(JwtSvidException.class);
        assertThatThrownBy(() -> open.validate(this.minter.mint(ALICE, List.of("api"), Instant.now().minusSeconds(5), true)))
                .isInstanceOf(JwtSvidException.class);
        assertThatThrownBy(() -> open.validate(new JwtMinter("example.org").mint(ALICE, List.of("api"), Duration.ofMinutes(5))))
                .isInstanceOf(JwtSvidException.class);
        assertThatThrownBy(() -> validator.validate(this.minter.mint(ALICE, List.of("api"), Duration.ofMinutes(5))))
                .isInstanceOf(JwtSvidException.class).hasMessage("SPIFFE ID " + ALICE + " is not allowed");
        assertThatThrownBy(() -> open.validate("not-a-jwt")).isInstanceOf(JwtSvidException.class);
    }

    @Test
    @DisplayName("accepts a token carrying any one of the expected audiences, and refuses one carrying none")
    void anyAudience() throws Exception {
        SpiffeJwtValidator validator = new SpiffeJwtValidator(() -> this.bundles, Set.of("api", "admin"),
                SpiffeIdMatcher.any());
        assertThat(validator.validate(this.minter.mint(ALICE, List.of("admin"), Duration.ofMinutes(5)))
                .getAudience()).containsExactly("admin");
        assertThat(validator.validate(this.minter.mint(ALICE, List.of("other", "api"), Duration.ofMinutes(5)))
                .getSpiffeId()).hasToString(ALICE);
        assertThatThrownBy(() -> validator.validate(this.minter.mint(ALICE, List.of("other"), Duration.ofMinutes(5))))
                .isInstanceOf(JwtSvidException.class).hasMessageContaining("[admin, api]");
        assertThatThrownBy(() -> validator.validate(
                new JwtMinter("example.org").mint(ALICE, List.of("api"), Duration.ofMinutes(5))))
                .isInstanceOf(JwtSvidException.class);
        assertThatThrownBy(() -> validator.validate("not-a-jwt")).isInstanceOf(JwtSvidException.class);
    }

    @Test
    @DisplayName("a token validated once is served from the cache until it expires on the validator's clock")
    void cachesValidatedTokens() throws Exception {
        Instant now = Instant.now();
        AtomicReference<Instant> time = new AtomicReference<>(now);
        SpiffeJwtValidator validator = new SpiffeJwtValidator(() -> this.bundles, Set.of("api"),
                SpiffeIdMatcher.any(), clock(time));
        String token = this.minter.mint(ALICE, List.of("api"), now.plusSeconds(60), true);

        JwtSvid first = validator.validate(token);
        // parseAndValidate returns a new instance each time, so the same one means no second verification.
        assertThat(validator.validate(token)).isSameAs(first);

        time.set(now.plusSeconds(61));
        assertThatThrownBy(() -> validator.validate(token)).isInstanceOf(JwtSvidException.class)
                .hasMessageContaining("expired");
    }

    @Test
    @DisplayName("an ID taken off a refreshing allow-list is refused at once, even with its token cached")
    void allowListChangeAppliesToCachedTokens() throws Exception {
        AtomicReference<List<String>> ids = new AtomicReference<>(List.of(ALICE));
        SpiffeJwtValidator validator = new SpiffeJwtValidator(() -> this.bundles, Set.of("api"),
                SpiffeIdMatcher.refreshing(ids::get));
        String token = this.minter.mint(ALICE, List.of("api"), Duration.ofMinutes(5));
        validator.validate(token);

        ids.set(List.of("spiffe://example.org/bob"));
        assertThatThrownBy(() -> validator.validate(token)).isInstanceOf(JwtSvidException.class)
                .hasMessageContaining("not allowed");
    }

    @Test
    @DisplayName("a new JWT bundle set discards the cached tokens, so a removed signer is refused at once")
    void bundleChangeInvalidatesTheCache() throws Exception {
        AtomicReference<JwtBundleSet> current = new AtomicReference<>(this.bundles);
        SpiffeJwtValidator validator = new SpiffeJwtValidator(current::get, Set.of("api"), SpiffeIdMatcher.any());
        String token = this.minter.mint(ALICE, List.of("api"), Duration.ofMinutes(5));
        JwtSvid first = validator.validate(token);

        current.set(JwtBundleSet.of(List.of(this.minter.bundle())));
        assertThat(validator.validate(token)).isNotSameAs(first);

        current.set(JwtBundleSet.of(List.of(new JwtMinter("example.org").bundle())));
        assertThatThrownBy(() -> validator.validate(token)).isInstanceOf(JwtSvidException.class);
    }

    @Test
    @DisplayName("refused tokens are not cached, and a disallowed subject stays refused")
    void failuresAreNotCached() {
        SpiffeJwtValidator validator = new SpiffeJwtValidator(() -> this.bundles, Set.of("api"),
                SpiffeIdMatcher.of("spiffe://example.org/bob"));
        String token = this.minter.mint(ALICE, List.of("api"), Duration.ofMinutes(5));
        for (int i = 0; i < 2; i++) {
            assertThatThrownBy(() -> validator.validate(token)).isInstanceOf(JwtSvidException.class)
                    .hasMessageContaining("not allowed");
        }
    }

    private static Clock clock(AtomicReference<Instant> time) {
        return new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return time.get();
            }
        };
    }
}
