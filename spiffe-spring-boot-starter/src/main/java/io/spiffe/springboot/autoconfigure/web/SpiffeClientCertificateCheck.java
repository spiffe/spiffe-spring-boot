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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Checks how a server that serves SPIFFE bundles asks for client certificates, and on the main server makes
 * {@code need} the default when it serves SPIFFE bundles only.
 * <p>
 * A server that mixes SPIFFE and other bundles ({@code server-name-bundles}) and asks for client certificates stops
 * startup: {@code spiffe.ssl.allowed-ids} applies only during handshakes on the SPIFFE bundles, so a caller that picked
 * another bundle's server name would skip it. Without {@code client-auth}, such a server keeps Spring Boot's default,
 * {@code none}, and a warning says so.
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
        List<String> spiffe = new ArrayList<>();
        List<String> others = new ArrayList<>();
        classify(ssl.getBundle(), this.prefix + ".bundle", spiffe, others);
        for (Ssl.ServerNameSslBundle named : ssl.getServerNameBundles()) {
            classify(named.bundle(), this.prefix + ".server-name-bundles (" + named.serverName() + ")", spiffe,
                    others);
        }
        if (spiffe.isEmpty()) {
            return;
        }
        if (ssl.getClientAuth() == null) {
            if (others.isEmpty() && this.needByDefault) {
                ssl.setClientAuth(Ssl.ClientAuth.NEED);
                log.info(this.prefix + ".client-auth is not set: it defaults to need with " + this.prefix + ".bundle="
                        + ssl.getBundle() + "; set it to want to also accept callers without a client certificate");
            } else if (!others.isEmpty()) {
                log.warn(this.prefix + ".client-auth is not set on a server that mixes SPIFFE bundles (" + String.join(
                        ", ", spiffe) + ") with others (" + String.join(", ", others) + "), so it keeps Spring Boot's"
                        + " default, none: callers present no client certificate, spiffe.ssl.allowed-ids is not"
                        + " checked and the peer filter sees no SPIFFE ID");
            }
            return;
        }
        if (ssl.getClientAuth() == Ssl.ClientAuth.NONE || others.isEmpty()) {
            return;
        }
        String mix = this.prefix + ".client-auth=" + ssl.getClientAuth().name().toLowerCase(Locale.ROOT)
                + " asks for client certificates on a server that mixes SPIFFE bundles (" + String.join(", ", spiffe)
                + ") with others (" + String.join(", ", others) + ")";
        throw new SpiffeStartupException(mix, mix + ". spiffe.ssl.allowed-ids applies only during handshakes on the"
                + " SPIFFE bundles, so a caller that picked another bundle's server name would skip it.",
                "Serve SPIFFE bundles only (spiffe or spiffe.ssl.bundles.<name>) or no SPIFFE bundle on this server,"
                + " or set " + this.prefix + ".client-auth=none.");
    }

    private void classify(String name, String property, List<String> spiffe, List<String> others) {
        if (isSpiffeBundle(name)) {
            spiffe.add(property + "=" + name);
        } else {
            others.add(StringUtils.hasText(name) ? property + "=" + name : property + " not set");
        }
    }

    private boolean isSpiffeBundle(String name) {
        SslBundles bundles = this.bundles.getIfAvailable();
        return StringUtils.hasText(name) && bundles != null && bundles.getBundle(name) instanceof SpiffeSslBundle;
    }
}
