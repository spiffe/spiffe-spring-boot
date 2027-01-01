package io.spiffe.springboot.core.workloadapi;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link WorkloadApiAddress} parsing, precedence and socket probing.
 */
class WorkloadApiAddressTest {

    @Test
    @DisplayName("parses unix://, unix:, bare paths and tcp://")
    void parsesAllForms() {
        assertThat(WorkloadApiAddress.parse("unix:///run/spire/sockets/agent.sock").uri().getPath())
                .isEqualTo("/run/spire/sockets/agent.sock");
        assertThat(WorkloadApiAddress.parse("unix:/tmp/a.sock").uri().getPath()).isEqualTo("/tmp/a.sock");
        assertThat(WorkloadApiAddress.parse("/tmp/b.sock")).hasToString("unix:///tmp/b.sock");
        assertThat(WorkloadApiAddress.parse("tcp://127.0.0.1:8081")).hasToString("tcp://127.0.0.1:8081");
    }

    @Test
    @DisplayName("rejects relative paths and unknown schemes")
    void rejectsGarbage() {
        assertThatIllegalArgumentException().isThrownBy(() -> WorkloadApiAddress.parse("unix://relative.sock"));
        assertThatIllegalArgumentException().isThrownBy(() -> WorkloadApiAddress.parse("http://agent"));
        assertThatIllegalArgumentException().isThrownBy(() -> WorkloadApiAddress.parse("tcp://no-port"));
        assertThatIllegalArgumentException().isThrownBy(() -> WorkloadApiAddress.parse(" "));
    }

    @Test
    @DisplayName("explicit beats SPIFFE_ENDPOINT_SOCKET, which beats a well-known path")
    void precedence() {
        String env = "unix:///from/env.sock";
        List<String> known = List.of("/known.sock");
        assertThat(WorkloadApiAddress.resolve("/explicit.sock", env, known, p -> true)).get()
                .extracting(address -> address.uri().getPath()).isEqualTo("/explicit.sock");
        assertThat(WorkloadApiAddress.resolve(null, env, known, p -> true)).get()
                .extracting(address -> address.uri().getPath()).isEqualTo("/from/env.sock");
        assertThat(WorkloadApiAddress.resolve("", null, known, p -> true)).get()
                .extracting(address -> address.uri().getPath()).isEqualTo("/known.sock");
    }

    @Test
    @DisplayName("SPIFFE_ENDPOINT_SOCKET must carry a unix or tcp scheme, as the Workload Endpoint spec requires")
    void envNeedsScheme() {
        assertThatIllegalArgumentException()
                .isThrownBy(() -> WorkloadApiAddress.resolve(null, "/run/agent.sock", List.of(), p -> true))
                .withMessageContaining("SPIFFE_ENDPOINT_SOCKET");
        assertThat(WorkloadApiAddress.resolve(null, " unix:/run/agent.sock ", List.of(), p -> true)).get()
                .hasToString("unix:/run/agent.sock");
        assertThat(WorkloadApiAddress.resolve("/run/agent.sock", null, List.of(), p -> true)).get()
                .hasToString("unix:///run/agent.sock");
    }

    @Test
    @DisplayName("probes well-known SPIRE sockets in order and finds nothing when none exist")
    void probesKnownSockets() {
        assertThat(WorkloadApiAddress.resolve(null, null, WorkloadApiAddress.KNOWN_SOCKETS,
                p -> p.equals(Path.of("/spiffe-workload-api/spire-agent.sock")))).get()
                .extracting(address -> address.uri().getPath()).isEqualTo("/spiffe-workload-api/spire-agent.sock");
        assertThat(WorkloadApiAddress.resolve(null, null, WorkloadApiAddress.KNOWN_SOCKETS, p -> false)).isEmpty();
    }

    @Test
    @DisplayName("never probes /tmp, where any local user could put a socket and pose as the agent")
    void ignoresSharedDirectories() {
        assertThat(WorkloadApiAddress.resolve(null, null, WorkloadApiAddress.KNOWN_SOCKETS,
                p -> p.startsWith("/tmp") || p.startsWith("/var/tmp"))).isEmpty();
    }
}
