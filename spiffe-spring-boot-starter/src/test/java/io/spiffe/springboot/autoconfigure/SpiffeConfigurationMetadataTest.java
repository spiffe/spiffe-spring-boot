package io.spiffe.springboot.autoconfigure;

import io.spiffe.springboot.core.workloadapi.WorkloadApiAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for the hand-written configuration metadata: it must keep up with the code it documents.
 */
class SpiffeConfigurationMetadataTest {

    @Test
    @DisplayName("the metadata lists the real known-sockets default, the actuator switches and the bundle hints")
    void additionalMetadata() throws IOException {
        String json;
        try (InputStream in = getClass().getResourceAsStream("/META-INF/spring-configuration-metadata.json")) {
            assertThat(in).isNotNull();
            json = new String(in.readAllBytes(), StandardCharsets.UTF_8).replace("\\/", "/");
        }
        assertThat(json).contains(WorkloadApiAddress.KNOWN_SOCKETS.stream().map(s -> "\"" + s + "\"").toList())
                .contains("\"management.health.spiffe.enabled\"", "\"management.info.spiffe.enabled\"",
                        "\"server.ssl.bundle\"", "\"spring.http.clients.ssl.bundle\"",
                        "\"spiffe.jwt.client.refresh-margin\"");
    }
}
