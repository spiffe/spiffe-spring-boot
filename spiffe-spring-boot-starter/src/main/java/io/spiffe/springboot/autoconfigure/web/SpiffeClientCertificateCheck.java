package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.autoconfigure.diagnostics.internal.SpiffeStartupException;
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

import java.util.Locale;

/**
 * Stops startup when a server asks for client certificates without verifying them with a SPIFFE bundle, and on the
 * main server makes {@code need} the default client authentication for a SPIFFE bundle.
 * <p>
 * The peer filter, {@code @SpiffePeer} and Spring Security trust the SPIFFE ID of any client certificate the server
 * accepted, so a server whose trust store holds another CA would let that CA's certificates claim any SPIFFE ID.
 */
final class SpiffeClientCertificateCheck implements WebServerFactoryCustomizer<AbstractConfigurableWebServerFactory>,
        Ordered {

    private static final Log log = LogFactory.getLog(SpiffeClientCertificateCheck.class);

    private final String prefix;

    private final ObjectProvider<SslBundles> bundles;

    private final boolean needByDefault;

    SpiffeClientCertificateCheck(String prefix, ObjectProvider<SslBundles> bundles, boolean needByDefault) {
        this.prefix = prefix;
        this.bundles = bundles;
        this.needByDefault = needByDefault;
    }

    // After Spring Boot's customizers, which apply server.ssl and management.server.ssl to the factory.
    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    @Override
    public void customize(AbstractConfigurableWebServerFactory factory) {
        Ssl ssl = factory.getSsl();
        if (!Ssl.isEnabled(ssl)) {
            return;
        }
        if (ssl.getClientAuth() == null && this.needByDefault && isSpiffeBundle(ssl.getBundle())) {
            ssl.setClientAuth(Ssl.ClientAuth.NEED);
            log.info(this.prefix + ".client-auth is not set: it defaults to need with " + this.prefix + ".bundle="
                    + ssl.getBundle() + "; set it to want to also accept callers without a client certificate");
        }
        if (ssl.getClientAuth() == null || ssl.getClientAuth() == Ssl.ClientAuth.NONE) {
            return;
        }
        String clientAuth = this.prefix + ".client-auth=" + ssl.getClientAuth().name().toLowerCase(Locale.ROOT);
        require(ssl.getBundle(), this.prefix + ".bundle", clientAuth);
        for (Ssl.ServerNameSslBundle named : ssl.getServerNameBundles()) {
            require(named.bundle(), this.prefix + ".server-name-bundles (" + named.serverName() + ")", clientAuth);
        }
    }

    private void require(String name, String property, String clientAuth) {
        if (!StringUtils.hasText(name)) {
            throw refused(clientAuth + " asks for client certificates, but "
                    + property + " is not set: key store or certificate properties are not a SPIFFE bundle");
        }
        if (!isSpiffeBundle(name)) {
            throw refused(clientAuth + " asks for client certificates, but "
                    + property + "=" + name + " is not a SPIFFE bundle");
        }
    }

    private boolean isSpiffeBundle(String name) {
        SslBundles bundles = this.bundles.getIfAvailable();
        return StringUtils.hasText(name) && bundles != null && bundles.getBundle(name) instanceof SpiffeSslBundle;
    }

    private SpiffeStartupException refused(String message) {
        return new SpiffeStartupException(message, message + ". The SPIFFE starter trusts the SPIFFE ID of every client"
                + " certificate the server accepts, so a trust store with other CAs would let their certificates claim"
                + " any SPIFFE ID.", "Set " + this.prefix + ".bundle (and every " + this.prefix + ".server-name-bundles"
                + " entry) to spiffe or to a spiffe.ssl.bundles.<name> bundle, or set " + this.prefix
                + ".client-auth=none if this server does not need client certificates.");
    }
}
