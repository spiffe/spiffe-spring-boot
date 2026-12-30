package io.spiffe.springboot.core;

import io.spiffe.springboot.test.TestIdentitySource;
import io.spiffe.springboot.test.TestPki;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.awaitility.Awaitility.await;

/**
 * Tests for {@link AbstractSpiffeIdentitySource}: listener registrations and the close template.
 */
class AbstractSpiffeIdentitySourceTest {

    private static final String ALICE = "spiffe://example.org/ns/demo/sa/alice";

    private final TestPki pki = TestPki.forTrustDomain("example.org");

    @Test
    @DisplayName("closing a registration stops its notifications and leaves other registrations of the listener")
    void registrationRemovesListener() {
        try (TestIdentitySource source = new TestIdentitySource(this.pki, ALICE)) {
            List<X509Snapshot> first = new CopyOnWriteArrayList<>();
            List<X509Snapshot> second = new CopyOnWriteArrayList<>();
            SpiffeIdentityListener shared = first::add;
            SpiffeIdentitySource.ListenerRegistration removed = source.addListener(shared);
            source.addListener(shared);
            source.addListener(second::add);
            removed.close();
            removed.close();
            X509Snapshot rotated = source.rotate();
            // The constructor's notification may still be queued, so a listener can also see the first snapshot.
            await().atMost(Duration.ofSeconds(5)).until(() -> second.contains(rotated));
            // One notification task calls the listeners in registration order, so the shared one has run by now.
            assertThat(first).containsExactlyElementsOf(second);
        }
    }

    @Test
    @DisplayName("close runs the subclass hook once and stops publishing")
    void closeRunsHookOnce() {
        Closing source = new Closing(this.pki.snapshot(ALICE));
        source.close();
        source.close();
        assertThat(source.hookCalls.get()).isEqualTo(1);
        assertThat(source.closed()).isTrue();
        assertThatExceptionOfType(RejectedExecutionException.class)
                .isThrownBy(() -> source.republish(this.pki.snapshot(ALICE)));
    }

    /** Counts calls to the close hook. */
    private static final class Closing extends AbstractSpiffeIdentitySource {

        private final AtomicInteger hookCalls = new AtomicInteger();

        Closing(X509Snapshot snapshot) {
            super(Duration.ofMinutes(1));
            publishX509(snapshot);
        }

        void republish(X509Snapshot snapshot) {
            publishX509(snapshot);
        }

        boolean closed() {
            return isClosed();
        }

        @Override
        protected void doClose() {
            this.hookCalls.incrementAndGet();
        }

        @Override
        protected JwtSvid doFetchJwtSvid(String audience, String... extraAudiences) {
            throw new UnsupportedOperationException();
        }

        @Override
        public String sourceType() {
            return "test";
        }
    }
}
