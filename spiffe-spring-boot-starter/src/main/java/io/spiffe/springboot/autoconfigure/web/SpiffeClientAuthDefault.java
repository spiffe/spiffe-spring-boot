package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.ssl.SpiffeSslBundle;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.server.AbstractConfigurableWebServerFactory;
import org.springframework.boot.web.server.Ssl;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.core.Ordered;
import org.springframework.util.StringUtils;

/**
 * Makes {@code need} the default client authentication of the main server when it serves SPIFFE bundles only, as
 * neither {@code spiffe.ssl.allowed-ids} nor the peer filter could check a caller without a client certificate.
 */
final class SpiffeClientAuthDefault implements WebServerFactoryCustomizer<AbstractConfigurableWebServerFactory>,
        Ordered {

    private static final Log log = LogFactory.getLog(SpiffeClientAuthDefault.class);

    private final ObjectProvider<SslBundles> bundles;

    SpiffeClientAuthDefault(ObjectProvider<SslBundles> bundles) {
        this.bundles = bundles;
    }

    // After Spring Boot's customizers, which apply server.ssl to the factory.
    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    @Override
    public void customize(AbstractConfigurableWebServerFactory factory) {
        Ssl ssl = factory.getSsl();
        if (!Ssl.isEnabled(ssl) || ssl.getClientAuth() != null || !isSpiffeBundle(ssl.getBundle())) {
            return;
        }
        if (ssl.getServerNameBundles().stream().allMatch(named -> isSpiffeBundle(named.bundle()))) {
            ssl.setClientAuth(Ssl.ClientAuth.NEED);
            log.info("server.ssl.client-auth is not set: it defaults to need with server.ssl.bundle=" + ssl.getBundle()
                    + "; set it to want to also accept callers without a client certificate");
            return;
        }
        log.warn("server.ssl.client-auth is not set and server.ssl.server-name-bundles includes a bundle that is not a"
                + " SPIFFE bundle, so it keeps Spring Boot's default, none: callers present no client certificate, so"
                + " spiffe.ssl.allowed-ids is not checked and the peer filter sees no SPIFFE ID; set it to need or"
                + " want");
    }

    private boolean isSpiffeBundle(String name) {
        SslBundles bundles = this.bundles.getIfAvailable();
        return StringUtils.hasText(name) && bundles != null && bundles.getBundle(name) instanceof SpiffeSslBundle;
    }
}
