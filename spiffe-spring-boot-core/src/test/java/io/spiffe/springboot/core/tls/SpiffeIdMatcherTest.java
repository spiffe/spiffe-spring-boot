package io.spiffe.springboot.core.tls;

import io.spiffe.spiffeid.SpiffeId;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link SpiffeIdMatcher} patterns.
 */
class SpiffeIdMatcherTest {

    private static SpiffeId id(String value) {
        return SpiffeId.parse(value);
    }

    @Test
    @DisplayName("an empty or missing list is refused, never read as any ID")
    void empty() {
        assertThatIllegalArgumentException().isThrownBy(() -> SpiffeIdMatcher.of(List.of()))
                .withMessageContaining("at least one SPIFFE ID pattern");
        assertThatIllegalArgumentException().isThrownBy(() -> SpiffeIdMatcher.of((Collection<String>) null));
        assertThatIllegalArgumentException().isThrownBy(() -> SpiffeIdMatcher.of());
    }

    @Test
    @DisplayName("a null pattern is refused as invalid configuration")
    void nullPattern() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> SpiffeIdMatcher.of(Arrays.asList("spiffe://example.org/a", null)))
                .withMessageContaining("is null");
    }

    @Test
    @DisplayName("any() is the explicit way to accept any ID")
    void any() {
        assertThat(SpiffeIdMatcher.any().isAny()).isTrue();
        assertThat(SpiffeIdMatcher.any().matches(id("spiffe://a.org/x"))).isTrue();
        assertThat(SpiffeIdMatcher.any().matches(null)).isFalse();
        assertThat(SpiffeIdMatcher.any()).hasToString("any SPIFFE ID");
        assertThat(SpiffeIdMatcher.of("spiffe://a.org").isAny()).isFalse();
    }

    @Test
    @DisplayName("exact, prefix and trust-domain patterns")
    void patterns() {
        SpiffeIdMatcher matcher = SpiffeIdMatcher.of("spiffe://a.org/ns/demo/sa/alice", "spiffe://b.org/ns/prod/*",
                "spiffe://c.org");
        assertThat(matcher.matches(id("spiffe://a.org/ns/demo/sa/alice"))).isTrue();
        assertThat(matcher.matches(id("spiffe://a.org/ns/demo/sa/alice2"))).isFalse();
        assertThat(matcher.matches(id("spiffe://b.org/ns/prod/sa/x"))).isTrue();
        assertThat(matcher.matches(id("spiffe://b.org/ns/production/sa/x"))).isFalse();
        assertThat(matcher.matches(id("spiffe://c.org/anything/at/all"))).isTrue();
        assertThat(matcher.matches(id("spiffe://d.org/x"))).isFalse();
    }

    @Test
    @DisplayName("* matches any ID, alone or beside other patterns")
    void star() {
        assertThat(SpiffeIdMatcher.of("*").isAny()).isTrue();
        assertThat(SpiffeIdMatcher.of("spiffe://a.org/x", "*").matches(SpiffeId.parse("spiffe://b.org/y"))).isTrue();
        assertThat(SpiffeIdMatcher.of("*").matches(null)).isFalse();
    }

    @Test
    @DisplayName("rejects patterns that are not SPIFFE IDs")
    void rejectsGarbage() {
        assertThatIllegalArgumentException().isThrownBy(() -> SpiffeIdMatcher.of("https://a.org/x"));
        assertThatIllegalArgumentException().isThrownBy(() -> SpiffeIdMatcher.of("alice"));
    }
}
