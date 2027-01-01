package io.spiffe.springboot.autoconfigure;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for the hint {@link WorkloadApiAddresses} logs about SPIRE's default socket under /tmp.
 */
class WorkloadApiAddressesTest {

    @Test
    @DisplayName("names SPIRE's /tmp socket and how to use it when it exists, and says nothing otherwise")
    void unusedTmpSocket() {
        assertThat(WorkloadApiAddresses.unusedTmpSocket(p -> p.equals(Path.of("/tmp/spire-agent/public/api.sock"))))
                .get().asString().contains("/tmp/spire-agent/public/api.sock", "spiffe.workload-api.socket",
                        "SPIFFE_ENDPOINT_SOCKET", "not used");
        assertThat(WorkloadApiAddresses.unusedTmpSocket(p -> false)).isEmpty();
    }
}
