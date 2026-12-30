package io.spiffe.springboot.benchmarks;

import io.spiffe.springboot.core.jwt.JwtSvidCache;
import io.spiffe.svid.jwtsvid.JwtSvid;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * Simulates a Workload API outage seen by {@link JwtSvidCache}: counts renewal attempts and WARNING records over a
 * number of outbound calls spread evenly across the outage.
 * <p>
 * Run with {@code java -cp target/benchmarks.jar io.spiffe.springboot.benchmarks.RenewalOutageHarness [calls]
 * [outage-seconds]}; defaults are 10000 calls over 120 seconds.
 */
public final class RenewalOutageHarness {

    private RenewalOutageHarness() {
    }

    /**
     * Runs the simulation and prints the counts.
     *
     * @param args optional number of calls and outage length in seconds
     * @throws Exception if the token fixture cannot be created
     */
    public static void main(String[] args) throws Exception {
        int calls = (args.length > 0) ? Integer.parseInt(args[0]) : 10_000;
        long outageSeconds = (args.length > 1) ? Long.parseLong(args[1]) : 120;
        TokenFixture fixture = new TokenFixture("ES256");
        MutableClock clock = new MutableClock(Instant.now());
        AtomicBoolean down = new AtomicBoolean();
        AtomicInteger attempts = new AtomicInteger();
        JwtSvidCache cache = new JwtSvidCache((audience, extra) -> {
            attempts.incrementAndGet();
            if (down.get()) {
                throw new IllegalStateException("Workload API unavailable");
            }
            try {
                return JwtSvid.parseInsecure(fixture.mint("x"), Set.of(TokenFixture.AUDIENCE));
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        }, Duration.ofSeconds(30), clock, JwtSvidCache.DEFAULT_MAX_ENTRIES, Runnable::run);

        AtomicInteger warnings = new AtomicInteger();
        Logger logger = Logger.getLogger(JwtSvidCache.class.getName());
        logger.setUseParentHandlers(false);
        logger.addHandler(new Handler() {
            @Override
            public void publish(LogRecord record) {
                if (record.getLevel().intValue() >= Level.WARNING.intValue()) {
                    warnings.incrementAndGet();
                }
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        });

        cache.get(TokenFixture.AUDIENCE);
        // Past half-life of the one-hour token, well before its refresh margin: every call wants a background renewal.
        clock.advance(Duration.ofMinutes(31));
        attempts.set(0);
        down.set(true);
        Duration step = Duration.ofSeconds(outageSeconds).dividedBy(calls);
        for (int i = 0; i < calls; i++) {
            cache.get(TokenFixture.AUDIENCE);
            clock.advance(step);
        }
        System.out.printf("calls=%d outage=%ds renewal-attempts=%d warnings=%d%n", calls, outageSeconds,
                attempts.get(), warnings.get());
    }

    private static final class MutableClock extends Clock {

        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            this.now = this.now.plus(duration);
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return this.now;
        }
    }
}
