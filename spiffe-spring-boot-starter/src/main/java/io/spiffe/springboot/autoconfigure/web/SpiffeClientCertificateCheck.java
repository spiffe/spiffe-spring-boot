package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.ssl.SpiffeSslBundle;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.server.AbstractConfigurableWebServerFactory;
import org.springframework.boot.web.server.Ssl;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.core.Ordered;
import org.springframework.util.StringUtils;

import java.util.Locale;

/**
 * Stops startup when a server asks for client certificates without verifying them with a SPIFFE bundle.
 * <p>
 * The peer filter, {@code @SpiffePeer} and Spring Security trust the SPIFFE ID of any client certificate the server
 * accepted, so a server whose trust store holds another CA would let that CA's certificates claim any SPIFFE ID.
 */
final class SpiffeClientCertificateCheck implements WebServerFactoryCustomizer<AbstractConfigurableWebServerFactory>,
        Ordered {

    private final String prefix;

    private final ObjectProvider<SslBundles> bundles;

    SpiffeClientCertificateCheck(String prefix, ObjectProvider<SslBundles> bundles) {
        this.prefix = prefix;
        this.bundles = bundles;
    }

    // After Spring Boot's customizers, which apply server.ssl and management.server.ssl to the factory.
    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    @Override
    public void customize(AbstractConfigurableWebServerFactory factory) {
        Ssl ssl = factory.getSsl();
        if (!Ssl.isEnabled(ssl) || ssl.getClientAuth() == null || ssl.getClientAuth() == Ssl.ClientAuth.NONE) {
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
            throw new SpiffeClientCertificateException(this.prefix, clientAuth + " asks for client certificates, but "
                    + property + " is not set: key store or certificate properties are not a SPIFFE bundle");
        }
        SslBundles bundles = this.bundles.getIfAvailable();
        if (bundles == null || !(bundles.getBundle(name) instanceof SpiffeSslBundle)) {
            throw new SpiffeClientCertificateException(this.prefix, clientAuth + " asks for client certificates, but "
                    + property + "=" + name + " is not a SPIFFE bundle");
        }
    }
}
