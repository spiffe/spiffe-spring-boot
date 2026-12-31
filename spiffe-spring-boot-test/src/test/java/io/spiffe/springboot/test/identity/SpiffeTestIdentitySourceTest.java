package io.spiffe.springboot.test.identity;

import io.spiffe.springboot.autoconfigure.SpiffeWorkloadApiAutoConfiguration;
import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.test.autoconfigure.SpiffeTestAutoConfiguration;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SpiffeTestIdentitySourceTest {

    private final ApplicationContextRunner contexts = new ApplicationContextRunner().withConfiguration(
            AutoConfigurations.of(SpiffeTestAutoConfiguration.class, SpiffeWorkloadApiAutoConfiguration.class));

    @Test
    void holdsAnSvidThatChainsToItsBundle() throws Exception {
        try (SpiffeTestIdentitySource source = new SpiffeTestIdentitySource("spiffe://example.org/test")) {
            X509Snapshot snapshot = source.snapshot();
            assertThat(source.spiffeId()).hasToString("spiffe://example.org/test");
            snapshot.leaf().verify(snapshot.bundles().getBundleForTrustDomain(source.spiffeId().getTrustDomain())
                    .getX509Authorities().iterator().next().getPublicKey());
        }
    }

    @Test
    void rotationIssuesANewSvid() {
        try (SpiffeTestIdentitySource source = new SpiffeTestIdentitySource("spiffe://example.org/test")) {
            X509Snapshot first = source.snapshot();
            X509Snapshot next = source.rotate();
            assertThat(source.snapshot()).isSameAs(next);
            assertThat(next.leaf().getSerialNumber()).isNotEqualTo(first.leaf().getSerialNumber());
        }
    }

    @Test
    void jwtSvidsValidateAgainstItsJwtBundles() throws Exception {
        try (SpiffeTestIdentitySource source = new SpiffeTestIdentitySource("spiffe://example.org/test")) {
            JwtSvid own = source.fetchJwtSvid("orders");
            assertThat(own.getSpiffeId()).hasToString("spiffe://example.org/test");
            assertThat(source.fetchJwtSvid("orders", (String[]) null).getAudience()).containsExactly("orders");
            String token = source.mintJwtSvid("spiffe://example.org/billing", "orders");
            JwtSvid minted = JwtSvid.parseAndValidate(token, source.jwtBundles().orElseThrow(), Set.of("orders"));
            assertThat(minted.getSpiffeId()).hasToString("spiffe://example.org/billing");
        }
    }

    @Test
    void mintsOnlyForItsOwnTrustDomain() {
        try (SpiffeTestIdentitySource source = new SpiffeTestIdentitySource("spiffe://example.org/test")) {
            assertThatThrownBy(() -> source.mintJwtSvid("spiffe://other.org/billing", "orders"))
                    .isInstanceOf(IllegalArgumentException.class);
        }
    }

    @Test
    void theAutoConfigurationRegistersItForTheConfiguredId() {
        this.contexts.withPropertyValues("spiffe.test.id=spiffe://example.org/ns/a/sa/b").run(context -> {
            assertThat(context).hasSingleBean(SpiffeIdentitySource.class);
            assertThat(context.getBean(SpiffeIdentitySource.class).spiffeId())
                    .hasToString("spiffe://example.org/ns/a/sa/b");
        });
    }

    @Test
    void theAutoConfigurationBacksOffForAnIdentityOfTheTest() {
        SpiffeTestIdentitySource own = new SpiffeTestIdentitySource("spiffe://example.org/own");
        this.contexts.withBean(SpiffeIdentitySource.class, () -> own)
                .run(context -> assertThat(context.getBean(SpiffeIdentitySource.class)).isSameAs(own));
    }

    @Test
    void theAutoConfigurationHonoursSpiffeEnabled() {
        this.contexts.withPropertyValues("spiffe.enabled=false")
                .run(context -> assertThat(context).doesNotHaveBean(SpiffeIdentitySource.class));
    }
}
