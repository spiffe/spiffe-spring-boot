package io.spiffe.springboot.core.workloadapi;

import io.spiffe.exception.SocketEndpointAddressException;
import io.spiffe.workloadapi.Address;

import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;

/**
 * Where the Workload API listens, resolved from config, SPIFFE_ENDPOINT_SOCKET, or well-known agent paths.
 * <p>
 * Addresses are validated by java-spiffe's {@link Address#parseAddress(String)}, which applies the SPIFFE Workload
 * Endpoint rules. Use {@link #parse(String)} or {@link #resolve(String, String, List, Predicate)} to obtain a validated
 * address; the canonical constructor does not validate its argument.
 *
 * @param uri the {@code unix:} or {@code tcp:} URI of the Workload API
 */
public record WorkloadApiAddress(URI uri) {

    /** Environment variable that holds the Workload API address, as defined by the SPIFFE Workload Endpoint spec. */
    public static final String ENDPOINT_SOCKET_ENV = Address.SOCKET_ENV_VARIABLE;

    /**
     * SPIRE agent socket locations (plain and SPIFFE CSI driver), in probe order. SPIRE's own default under
     * {@code /tmp} is left out: until the agent has created that path, any local user can, and pose as the agent.
     */
    public static final List<String> KNOWN_SOCKETS = List.of(
            "/run/spire/sockets/agent.sock",
            "/run/spire/agent-sockets/api.sock",
            "/spiffe-workload-api/spire-agent.sock");

    /**
     * Accepts what java-spiffe accepts ({@code unix:///path}, {@code unix:/path}, {@code tcp://ip:port}) and a bare
     * absolute {@code /path}, read as a unix socket.
     * <p>
     * Surrounding whitespace is trimmed; the socket's existence is not checked.
     *
     * @param value the address to parse
     * @return the parsed address
     * @throws IllegalArgumentException if {@code value} is null, blank, or not a valid Workload API address
     */
    public static WorkloadApiAddress parse(String value) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("Workload API address is empty");
        }
        String v = value.trim();
        try {
            return new WorkloadApiAddress(Address.parseAddress(v.startsWith("/") ? "unix://" + v : v));
        } catch (SocketEndpointAddressException ex) {
            throw new IllegalArgumentException(ex.getMessage(), ex);
        }
    }

    /**
     * Explicit value first, then the env var, then the first well-known socket that exists.
     * <p>
     * The explicit value and the well-known paths are read as {@link #parse(String)} does. The environment value must
     * be a URI with a {@code unix} or {@code tcp} scheme, as the SPIFFE Workload Endpoint spec requires: a bare path is
     * rejected. A non-blank explicit or environment value that does not parse makes this method throw; it does not
     * fall back to the next source. Well-known sockets are probed in the order of {@code knownSockets}.
     *
     * @param explicit     the configured address; null or blank to skip it
     * @param fromEnv      the value of {@link #ENDPOINT_SOCKET_ENV}; null or blank to skip it
     * @param knownSockets the socket paths to probe, in order; each must be absolute
     * @param exists       tells whether a socket path exists
     * @return the resolved address, or empty when no source yields one
     * @throws IllegalArgumentException if the explicit value, the environment value, or a matching well-known path is
     *                                  not a valid address
     */
    public static Optional<WorkloadApiAddress> resolve(String explicit, String fromEnv, List<String> knownSockets,
            Predicate<Path> exists) {
        if (explicit != null && !explicit.isBlank()) {
            return Optional.of(parse(explicit));
        }
        if (fromEnv != null && !fromEnv.isBlank()) {
            try {
                return Optional.of(new WorkloadApiAddress(Address.parseAddress(fromEnv.trim())));
            } catch (SocketEndpointAddressException ex) {
                throw new IllegalArgumentException(ENDPOINT_SOCKET_ENV
                        + " must be a unix:///path or tcp://ip:port URI: " + ex.getMessage(), ex);
            }
        }
        return knownSockets.stream().filter(candidate -> exists.test(Path.of(candidate))).findFirst()
                .map(WorkloadApiAddress::parse);
    }

    @Override
    public String toString() {
        return this.uri.toString();
    }
}
