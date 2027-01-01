package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.autoconfigure.SpiffeProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for the default of {@code spiffe.mtls.server.exclude-paths}.
 */
class SpiffeExcludePathsTest {

    private final SpiffeProperties.Mtls.Server server = new SpiffeProperties().getMtls().getServer();

    @Test
    @DisplayName("by default only the Actuator health endpoints are excluded")
    void defaults() {
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, new MockEnvironment(), ""))
                .containsExactly("/actuator/health/**");
    }

    @Test
    @DisplayName("the default follows management.endpoints.web.base-path")
    void customBasePath() {
        MockEnvironment environment = new MockEnvironment().withProperty("management.endpoints.web.base-path", "/manage/");
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, environment, ""))
                .containsExactly("/manage/health/**");
    }

    @Test
    @DisplayName("an Actuator base path of / excludes /health, where Actuator serves it, not the whole application")
    void rootBasePath() {
        MockEnvironment environment = new MockEnvironment().withProperty("management.endpoints.web.base-path", "/");
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, environment, "")).containsExactly("/health/**");
    }

    @Test
    @DisplayName("a remapped health endpoint is followed")
    void remappedHealth() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("management.endpoints.web.path-mapping.health", "/status/");
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, environment, ""))
                .containsExactly("/actuator/status/**");
    }

    @Test
    @DisplayName("the /livez and /readyz paths are excluded only when Actuator adds them on the main port")
    void additionalProbePaths() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("management.endpoint.health.probes.add-additional-paths", "true");
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, environment, ""))
                .containsExactly("/actuator/health/**", "/livez", "/readyz");
    }

    @Test
    @DisplayName("configured exclude paths replace the default, and an empty list excludes nothing")
    void configured() {
        this.server.setExcludePaths(List.of("/probe"));
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, new MockEnvironment(), ""))
                .containsExactly("/probe");
        this.server.setExcludePaths(List.of());
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, new MockEnvironment(), "")).isEmpty();
    }

    @Test
    @DisplayName("the default is below Spring MVC's servlet path, and configured paths are taken as written")
    void servletPath() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("management.endpoint.health.probes.add-additional-paths", "true");
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, environment, "/api"))
                .containsExactly("/api/actuator/health/**", "/api/livez", "/api/readyz");
        this.server.setExcludePaths(List.of("/api/public/**"));
        assertThat(SpiffeWebAutoConfiguration.excludePaths(this.server, new MockEnvironment(), "/api"))
                .containsExactly("/api/public/**");
    }
}
