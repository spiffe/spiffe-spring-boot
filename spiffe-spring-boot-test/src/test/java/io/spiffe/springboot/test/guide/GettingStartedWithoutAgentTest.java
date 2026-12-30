package io.spiffe.springboot.test.guide;

import io.spiffe.springboot.core.SpiffeIdentitySource;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.test.TestApplication;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.server.context.WebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The configuration of the getting-started guide, started with no agent and no test identity.
 */
class GettingStartedWithoutAgentTest {

    private static final String[] NO_AGENT = { "spring.config.name=guide", "server.port=0",
            "spiffe.workload-api.known-sockets=/nonexistent/agent.sock", "spiffe.workload-api.init-timeout=1s" };

    @Test
    void theDefaultProfileStartsOnPlainHttp() {
        try (ConfigurableApplicationContext context = new SpringApplicationBuilder(TestApplication.class)
                .properties(NO_AGENT).run()) {
            assertThat(context.getBeanNamesForType(SpiffeIdentitySource.class)).isEmpty();
            assertThat(((WebServerApplicationContext) context).getWebServer().getPort()).isPositive();
            assertThat(context.getEnvironment().getProperty("server.ssl.bundle")).isNull();
        }
    }

    @Test
    void theMtlsProfileFailsWithAClearMessage() {
        assertThatThrownBy(() -> new SpringApplicationBuilder(TestApplication.class).properties(NO_AGENT)
                .profiles("mtls").run().close())
                .rootCause().isInstanceOf(SpiffeIdentityException.class)
                .hasMessageContaining("no Workload API socket appeared");
    }
}
