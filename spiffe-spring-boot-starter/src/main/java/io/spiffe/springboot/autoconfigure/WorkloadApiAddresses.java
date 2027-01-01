package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.Environment;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;

/**
 * Resolves the Workload API address from the Spring Environment, so tests and env vars go through the same path.
 */
final class WorkloadApiAddresses {

    private static final Log log = LogFactory.getLog(WorkloadApiAddresses.class);

    private static final long POLL_MILLIS = 100;

    // SPIRE's default socket: never probed, as any local user can create it in /tmp before the agent does.
    static final String SPIRE_TMP_SOCKET = "/tmp/spire-agent/public/api.sock";

    private WorkloadApiAddresses() {
    }

    static Optional<WorkloadApiAddress> resolve(Environment environment) {
        Binder binder = Binder.get(environment);
        String explicit = binder.bind("spiffe.workload-api.socket", String.class).orElse(null);
        List<String> known = binder.bind("spiffe.workload-api.known-sockets", Bindable.listOf(String.class))
                .orElse(WorkloadApiAddress.KNOWN_SOCKETS);
        return WorkloadApiAddress.resolve(explicit, environment.getProperty(WorkloadApiAddress.ENDPOINT_SOCKET_ENV),
                known, Files::exists);
    }

    /** Waits for an address to resolve, for a required Workload API whose socket is mounted a moment after startup. */
    static WorkloadApiAddress await(Environment environment, Duration timeout, List<String> knownSockets) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (true) {
            Optional<WorkloadApiAddress> address = resolve(environment);
            if (address.isPresent()) {
                return address.get();
            }
            if (System.nanoTime() >= deadline) {
                warnIfUnusedTmpSocket();
                throw new SpiffeIdentityException("spiffe.workload-api.required=true, but no Workload API socket"
                        + " appeared within " + timeout + ": set spiffe.workload-api.socket or SPIFFE_ENDPOINT_SOCKET,"
                        + " or mount the agent socket at one of " + knownSockets);
            }
            try {
                Thread.sleep(POLL_MILLIS);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw new SpiffeIdentityException("interrupted waiting for the Workload API socket", ex);
            }
        }
    }

    /** Logs, when no socket was found, that SPIRE's default socket under /tmp exists but is not used. */
    static void warnIfUnusedTmpSocket() {
        unusedTmpSocket(Files::exists).ifPresent(log::warn);
    }

    static Optional<String> unusedTmpSocket(Predicate<Path> exists) {
        if (!exists.test(Path.of(SPIRE_TMP_SOCKET))) {
            return Optional.empty();
        }
        return Optional.of("A socket exists at " + SPIRE_TMP_SOCKET + " but is not used: set spiffe.workload-api.socket"
                + " (or SPIFFE_ENDPOINT_SOCKET) to unix://" + SPIRE_TMP_SOCKET + " to use it");
    }
}
