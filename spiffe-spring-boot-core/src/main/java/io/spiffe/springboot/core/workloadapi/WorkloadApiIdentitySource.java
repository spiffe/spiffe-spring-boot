package io.spiffe.springboot.core.workloadapi;

import io.grpc.Context;
import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.springboot.core.AbstractSpiffeIdentitySource;
import io.spiffe.springboot.core.X509Snapshot;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.svid.jwtsvid.JwtSvid;
import io.spiffe.svid.x509svid.X509Svid;
import io.spiffe.workloadapi.DefaultWorkloadApiClient;
import io.spiffe.workloadapi.Watcher;
import io.spiffe.workloadapi.WorkloadApiClient;
import io.spiffe.workloadapi.X509Context;
import io.spiffe.workloadapi.retry.ExponentialBackoffPolicy;

import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Identity source that watches a SPIFFE Workload API (such as a SPIRE agent) through java-spiffe's
 * {@link WorkloadApiClient}.
 * <p>
 * The client keeps two server-streaming calls open, one for X.509 SVIDs and one for JWT bundles, and reopens a stream
 * that fails with a delay that starts at 500&nbsp;ms and doubles up to {@link Options#maxBackoff()}; the delay goes
 * back to 500&nbsp;ms after each update. The transport is the starter's {@code grpc-netty-shaded} channel provider,
 * which java-spiffe finds through {@link java.util.ServiceLoader}.
 * <p>
 * An update that cannot be used (for example a certificate that does not parse, mismatched SPIFFE IDs, or no SVID
 * matching {@link Options#svidHint()}) is logged and ignored, so the previous identity stays in use. JWT-SVIDs are
 * fetched on demand, each call bounded by {@link Options#jwtFetchTimeout()}, and cached.
 */
public final class WorkloadApiIdentitySource extends AbstractSpiffeIdentitySource {

    private static final Logger log = Logger.getLogger(WorkloadApiIdentitySource.class.getName());

    private static final Duration INITIAL_BACKOFF = Duration.ofMillis(500);

    // Comes on top of the init timeout, so kept short: a local agent that refuses does so at once.
    private static final long DIAGNOSIS_TIMEOUT_MILLIS = 200;

    /**
     * Tunables; defaults suit a node agent on the same host.
     * <p>
     * Instances are immutable; use {@link #defaults()} or start from {@link #builder()}.
     */
    public static final class Options {

        private final Duration initTimeout;

        private final Duration jwtRefreshMargin;

        private final Duration jwtFetchTimeout;

        private final String svidHint;

        private final Duration maxBackoff;

        private final int jwtCacheSize;

        private Options(Builder builder) {
            this.initTimeout = builder.initTimeout;
            this.jwtRefreshMargin = builder.jwtRefreshMargin;
            this.jwtFetchTimeout = builder.jwtFetchTimeout;
            this.svidHint = builder.svidHint;
            this.maxBackoff = builder.maxBackoff;
            this.jwtCacheSize = builder.jwtCacheSize;
        }

        /**
         * Returns the default options: 30 s init timeout, 1 min JWT refresh margin, 10 s JWT fetch timeout, no SVID
         * hint, 30 s maximum backoff, and a JWT-SVID cache of 256 audience sets.
         *
         * @return the default options
         */
        public static Options defaults() {
            return builder().build();
        }

        /**
         * Returns a builder preset with the {@linkplain #defaults() default} values.
         *
         * @return a new builder
         */
        public static Builder builder() {
            return new Builder();
        }

        /**
         * Returns how long construction waits for the first X.509 SVID.
         *
         * @return the init timeout
         */
        public Duration initTimeout() {
            return this.initTimeout;
        }

        /**
         * Returns how close to expiry a cached JWT-SVID is renewed (it is also renewed at half-life).
         *
         * @return the JWT refresh margin
         */
        public Duration jwtRefreshMargin() {
            return this.jwtRefreshMargin;
        }

        /**
         * Returns the deadline of each JWT-SVID fetch call.
         *
         * @return the JWT fetch timeout
         */
        public Duration jwtFetchTimeout() {
            return this.jwtFetchTimeout;
        }

        /**
         * Returns the hint of the X.509 SVID to use when the workload has several.
         *
         * @return the SVID hint, or {@code null} to select the first SVID returned by the agent
         */
        public String svidHint() {
            return this.svidHint;
        }

        /**
         * Returns the upper bound of the reconnect delay.
         *
         * @return the maximum backoff
         */
        public Duration maxBackoff() {
            return this.maxBackoff;
        }

        /**
         * Returns the number of audience sets whose JWT-SVID is cached.
         *
         * @return the JWT-SVID cache size
         */
        public int jwtCacheSize() {
            return this.jwtCacheSize;
        }

        /**
         * Builds {@link Options}; every value starts at its default.
         */
        public static final class Builder {

            private Duration initTimeout = Duration.ofSeconds(30);

            private Duration jwtRefreshMargin = Duration.ofMinutes(1);

            private Duration jwtFetchTimeout = Duration.ofSeconds(10);

            private String svidHint;

            private Duration maxBackoff = Duration.ofSeconds(30);

            private int jwtCacheSize = 256;

            private Builder() {
            }

            /**
             * Sets how long construction waits for the first X.509 SVID.
             *
             * @param initTimeout the init timeout
             * @return this builder
             * @throws NullPointerException if {@code initTimeout} is null
             */
            public Builder initTimeout(Duration initTimeout) {
                this.initTimeout = Objects.requireNonNull(initTimeout, "initTimeout");
                return this;
            }

            /**
             * Sets how close to expiry a cached JWT-SVID is renewed (it is also renewed at half-life).
             *
             * @param jwtRefreshMargin the JWT refresh margin
             * @return this builder
             * @throws NullPointerException if {@code jwtRefreshMargin} is null
             */
            public Builder jwtRefreshMargin(Duration jwtRefreshMargin) {
                this.jwtRefreshMargin = Objects.requireNonNull(jwtRefreshMargin, "jwtRefreshMargin");
                return this;
            }

            /**
             * Sets the deadline of each JWT-SVID fetch call.
             *
             * @param jwtFetchTimeout the JWT fetch timeout
             * @return this builder
             * @throws NullPointerException if {@code jwtFetchTimeout} is null
             */
            public Builder jwtFetchTimeout(Duration jwtFetchTimeout) {
                this.jwtFetchTimeout = Objects.requireNonNull(jwtFetchTimeout, "jwtFetchTimeout");
                return this;
            }

            /**
             * Sets the hint of the X.509 SVID to use when the workload has several; JWT-SVIDs are fetched for that
             * SVID's SPIFFE ID.
             *
             * @param svidHint the SVID hint; null or blank selects the first SVID returned by the agent
             * @return this builder
             */
            public Builder svidHint(String svidHint) {
                this.svidHint = (svidHint == null || svidHint.isBlank()) ? null : svidHint;
                return this;
            }

            /**
             * Sets the upper bound of the reconnect delay.
             *
             * @param maxBackoff the maximum backoff
             * @return this builder
             * @throws NullPointerException if {@code maxBackoff} is null
             */
            public Builder maxBackoff(Duration maxBackoff) {
                this.maxBackoff = Objects.requireNonNull(maxBackoff, "maxBackoff");
                return this;
            }

            /**
             * Sets the number of audience sets whose JWT-SVID is cached; the least recently used is evicted.
             *
             * @param jwtCacheSize the JWT-SVID cache size
             * @return this builder
             * @throws IllegalArgumentException if {@code jwtCacheSize} is less than 1
             */
            public Builder jwtCacheSize(int jwtCacheSize) {
                if (jwtCacheSize < 1) {
                    throw new IllegalArgumentException("jwtCacheSize must be at least 1, was " + jwtCacheSize);
                }
                this.jwtCacheSize = jwtCacheSize;
                return this;
            }

            /**
             * Builds the options.
             *
             * @return the immutable options
             */
            public Options build() {
                return new Options(this);
            }
        }
    }

    private final WorkloadApiClient client;

    private final Options options;

    private final String description;

    private final ScheduledExecutorService deadlines = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "spiffe-workload-api-deadline");
        t.setDaemon(true);
        return t;
    });

    /**
     * Connects to the given address and blocks until the first SVID arrives or initTimeout elapses.
     * <p>
     * The java-spiffe client is created here and owned by the returned source; it is closed if construction fails.
     *
     * @param address the Workload API endpoint
     * @param options the tunables
     * @return a source holding the workload's first X.509 SVID
     * @throws SpiffeIdentityException if java-spiffe rejects the address, if no X.509 SVID arrives within
     *                                 {@link Options#initTimeout()}, or if the thread is interrupted while waiting
     */
    public static WorkloadApiIdentitySource connect(WorkloadApiAddress address, Options options) {
        WorkloadApiClient client;
        try {
            client = DefaultWorkloadApiClient.newClient(DefaultWorkloadApiClient.ClientOptions.builder()
                    .spiffeSocketPath(address.toString())
                    .exponentialBackoffPolicy(new ExponentialBackoffPolicy(INITIAL_BACKOFF, options.maxBackoff(),
                            ExponentialBackoffPolicy.UNLIMITED_RETRIES, 2))
                    .build());
        } catch (SocketEndpointAddressException ex) {
            throw new SpiffeIdentityException("invalid Workload API address " + address + ": " + ex.getMessage(), ex);
        }
        try {
            return new WorkloadApiIdentitySource(client, options, address.toString());
        } catch (RuntimeException ex) {
            closeQuietly(client);
            throw ex;
        }
    }

    /**
     * For callers (and tests) that build their own java-spiffe client; closing this source closes the client.
     * <p>
     * Starts both watches and blocks until the first X.509 SVID arrives or {@link Options#initTimeout()} elapses. On
     * timeout the source is closed, including {@code client}, before the exception is thrown.
     *
     * @param client      the java-spiffe Workload API client, owned by this source from now on
     * @param options     the tunables
     * @param description a human-readable description of the endpoint, for logs and error messages
     * @throws NullPointerException    if {@code client} or {@code options} is null
     * @throws SpiffeIdentityException if no X.509 SVID arrives within {@link Options#initTimeout()}, or if the thread
     *                                 is interrupted while waiting
     */
    public WorkloadApiIdentitySource(WorkloadApiClient client, Options options, String description) {
        super(options.jwtRefreshMargin(), options.jwtCacheSize());
        this.client = Objects.requireNonNull(client, "client");
        this.options = options;
        this.description = description;
        client.watchX509Context(watcher("X.509 SVID", context -> publishX509(toSnapshot(context))));
        client.watchJwtBundles(watcher("JWT bundles", this::publishJwtBundles));
        awaitFirstUpdate(options.initTimeout(), "the Workload API at " + description);
        log.info(() -> "SPIFFE identity " + spiffeId() + " obtained from the Workload API at " + description);
    }

    @Override
    public String sourceType() {
        return "workload-api";
    }

    /**
     * Returns the description of the endpoint this source is connected to.
     *
     * @return the description given at construction; for {@link #connect(WorkloadApiAddress, Options)}, the address
     */
    public String description() {
        return this.description;
    }

    @Override
    protected JwtSvid doFetchJwtSvid(String audience, String... extraAudiences) {
        // java-spiffe sets no deadline of its own; the gRPC context's deadline reaches its blocking call.
        // Asking for this source's SPIFFE ID keeps the JWT-SVID on the identity the X.509 SVID (and its hint) chose.
        SpiffeId subject = spiffeId();
        try (Context.CancellableContext context = Context.current()
                .withDeadlineAfter(this.options.jwtFetchTimeout().toMillis(), TimeUnit.MILLISECONDS, this.deadlines)) {
            return context.call(() -> this.client.fetchJwtSvid(subject, audience, extraAudiences));
        } catch (Exception ex) {
            throw new SpiffeIdentityException("Workload API refused a JWT-SVID for " + audience + ": " + rootMessage(ex), ex);
        }
    }

    // java-spiffe retries a failing watch without telling the watcher why; one plain call gets the agent's answer.
    @Override
    protected String firstUpdateFailure() {
        try (Context.CancellableContext context = Context.current()
                .withDeadlineAfter(DIAGNOSIS_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS, this.deadlines)) {
            context.call(this.client::fetchX509Context);
            return null;
        } catch (Exception ex) {
            return rootMessage(ex);
        }
    }

    private X509Snapshot toSnapshot(X509Context context) {
        String hint = this.options.svidHint();
        X509Svid svid = (hint == null || hint.isBlank()) ? context.getDefaultSvid()
                : context.getX509Svids().stream()
                        .filter(s -> hint.equals(s.getHint()))
                        .findFirst()
                        .orElseThrow(() -> new SpiffeIdentityException("no X.509 SVID with hint \"" + hint + "\""));
        return new X509Snapshot(svid, context.getX509BundleSet(), Instant.now());
    }

    private <T> Watcher<T> watcher(String what, Consumer<T> onUpdate) {
        return new Watcher<>() {
            @Override
            public void onUpdate(T update) {
                try {
                    onUpdate.accept(update);
                } catch (RuntimeException ex) {
                    log.log(Level.WARNING, ex, () -> "ignoring an unusable " + what + " update from the Workload API");
                }
            }

            @Override
            public void onError(Throwable error) {
                if (!isClosed()) {
                    log.log(Level.WARNING, () -> "Workload API " + what + " watch: " + rootMessage(error));
                    publishError(error);
                }
            }
        };
    }

    @Override
    protected void doClose() {
        closeQuietly(this.client);
        this.deadlines.shutdownNow();
    }

    private static void closeQuietly(WorkloadApiClient client) {
        try {
            client.close();
        } catch (Exception ex) {
            log.log(Level.FINE, "error closing the Workload API client", ex);
        }
    }

    private static String rootMessage(Throwable error) {
        Throwable root = error;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        return root == error ? String.valueOf(error.getMessage()) : error.getMessage() + " (" + root + ")";
    }
}
