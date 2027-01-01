package io.spiffe.springboot.autoconfigure.ssl;

import io.spiffe.springboot.autoconfigure.diagnostics.internal.SpiffeStartupException;
import io.spiffe.springboot.ssl.SpiffeSslBundle;
import org.apache.catalina.connector.Connector;
import org.apache.coyote.http11.AbstractHttp11Protocol;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.springframework.boot.SpringBootVersion;
import org.springframework.boot.ssl.SslBundle;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.tomcat.TomcatWebServerFactory;
import org.springframework.boot.web.server.Ssl;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.util.StringUtils;

import java.util.regex.Pattern;

/**
 * Hands Tomcat connectors serving a SPIFFE bundle an SSL context built from the bundle's managers rather than its stores.
 */
final class SpiffeTomcatSslCustomizer implements WebServerFactoryCustomizer<TomcatWebServerFactory> {

    // Spring Boot reconfigures Tomcat on every bundle update, so at every SVID rotation. Up to 4.0.8 and 4.1.1 it does
    // so with a new SSLHostConfig, which lacks the context set here: Tomcat then accepts any SVID of a trusted domain.
    private static final Pattern LOSES_CONTEXT = Pattern.compile("4\\.(0\\.[0-8]|1\\.[01])([.-].*)?");

    private final SslBundles bundles;

    private final String bootVersion;

    SpiffeTomcatSslCustomizer(SslBundles bundles) {
        // The spring-boot jar's version: a build pinning spring-boot-tomcat apart from the BOM is not detected.
        this(bundles, SpringBootVersion.getVersion());
    }

    SpiffeTomcatSslCustomizer(SslBundles bundles, String bootVersion) {
        this.bundles = bundles;
        this.bootVersion = bootVersion;
    }

    @Override
    public void customize(TomcatWebServerFactory factory) {
        // Connector customizers run after Boot has applied the bundle's stores, so the context set here wins.
        factory.addConnectorCustomizers(connector -> customize(connector, factory.getSsl()));
    }

    private void customize(Connector connector, Ssl ssl) {
        if (!Ssl.isEnabled(ssl) || !(connector.getProtocolHandler() instanceof AbstractHttp11Protocol<?> protocol)) {
            return;
        }
        apply(protocol, protocol.getDefaultSSLHostConfigName(), ssl.getBundle());
        ssl.getServerNameBundles().forEach(named -> apply(protocol, named.serverName(), named.bundle()));
    }

    private void apply(AbstractHttp11Protocol<?> protocol, String hostName, String bundleName) {
        if (!StringUtils.hasText(bundleName)) {
            return;
        }
        SslBundle bundle = this.bundles.getBundle(bundleName);
        if (!(bundle instanceof SpiffeSslBundle)) {
            return;
        }
        if (losesSslContext(this.bootVersion)) {
            throw new SpiffeStartupException("Tomcat cannot serve the SPIFFE bundle \"" + bundleName
                    + "\" on Spring Boot " + this.bootVersion + ", which drops the bundle's SSL context on every SVID"
                    + " rotation, and spiffe.ssl.allowed-ids with it; use Spring Boot 4.0.9, 4.1.2 or later",
                    "Tomcat cannot serve the SPIFFE SSL bundle '" + bundleName + "' on Spring Boot " + this.bootVersion
                    + ". This version replaces Tomcat's TLS configuration on every bundle update, which drops the"
                    + " SPIFFE SSL context: around an SVID rotation, a caller that is not on spiffe.ssl.allowed-ids"
                    + " could get past the TLS handshake.", "Use Spring Boot 4.0.9, 4.1.2 or later.");
        }
        // The managers read the live snapshot, so this one context stays current across rotations and bundle reloads.
        SpiffeTomcatSslContext context = new SpiffeTomcatSslContext(bundle);
        for (SSLHostConfig config : protocol.findSslHostConfigs()) {
            if (hostName.equalsIgnoreCase(config.getHostName())) {
                config.getCertificates().forEach(certificate -> certificate.setSslContext(context));
            }
        }
    }

    /** Returns whether {@code bootVersion} reconfigures Tomcat in a way that drops the SPIFFE SSL context. */
    static boolean losesSslContext(String bootVersion) {
        return LOSES_CONTEXT.matcher(bootVersion).matches();
    }
}
