package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.autoconfigure.diagnostics.internal.SpiffeStartupException;
import io.spiffe.springboot.ssl.SpiffeSslBundle;
import io.spiffe.springboot.web.internal.SpiffeClientCertificateTrust;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.ssl.SslBundles;
import org.springframework.boot.web.server.AbstractConfigurableWebServerFactory;
import org.springframework.boot.web.server.Ssl;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.core.Ordered;
import org.springframework.util.StringUtils;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.BooleanSupplier;

/**
 * Decides, for each server that asks for client certificates, whether those certificates may identify SPIFFE callers,
 * and on the main server makes {@code need} the default client authentication for a SPIFFE bundle.
 * <p>
 * The peer filter, {@code @SpiffePeer} and Spring Security trust the SPIFFE ID of a client certificate, which only a
 * SPIFFE bundle verifies against the ID's own trust domain. A server that asks for client certificates with other
 * bundles only, such as a company CA for incoming calls, turns that trust off for the whole application. Startup fails
 * when such a server also has SPIFFE authorization to enforce, or when one server mixes SPIFFE and other bundles.
 */
final class SpiffeClientCertificateCheck implements WebServerFactoryCustomizer<AbstractConfigurableWebServerFactory>,
        Ordered {

    private static final Log log = LogFactory.getLog(SpiffeClientCertificateCheck.class);

    private final String prefix;

    private final ObjectProvider<SslBundles> bundles;

    private final boolean needByDefault;

    private final SpiffeClientCertificateTrust trust;

    private final BooleanSupplier authorizes;

    SpiffeClientCertificateCheck(String prefix, ObjectProvider<SslBundles> bundles, boolean needByDefault,
            SpiffeClientCertificateTrust trust, BooleanSupplier authorizes) {
        this.prefix = prefix;
        this.bundles = bundles;
        this.needByDefault = needByDefault;
        this.trust = trust;
        this.authorizes = authorizes;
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
        // Only a server on SPIFFE bundles alone: with another bundle too, need would fail the mixed-bundle check.
        if (ssl.getClientAuth() == null && this.needByDefault && isSpiffeBundle(ssl.getBundle())
                && ssl.getServerNameBundles().stream().allMatch(named -> isSpiffeBundle(named.bundle()))) {
            ssl.setClientAuth(Ssl.ClientAuth.NEED);
            log.info(this.prefix + ".client-auth is not set: it defaults to need with " + this.prefix + ".bundle="
                    + ssl.getBundle() + "; set it to want to also accept callers without a client certificate");
        }
        if (ssl.getClientAuth() == null || ssl.getClientAuth() == Ssl.ClientAuth.NONE) {
            return;
        }
        String clientAuth = this.prefix + ".client-auth=" + ssl.getClientAuth().name().toLowerCase(Locale.ROOT);
        Map<String, String> others = new LinkedHashMap<>();
        boolean spiffe = classify(ssl.getBundle(), this.prefix + ".bundle", others);
        for (Ssl.ServerNameSslBundle named : ssl.getServerNameBundles()) {
            spiffe |= classify(named.bundle(), this.prefix + ".server-name-bundles (" + named.serverName() + ")",
                    others);
        }
        if (others.isEmpty()) {
            return;
        }
        String notSpiffe = clientAuth + " asks for client certificates, but " + String.join(", ", others.values());
        if (spiffe) {
            throw new SpiffeStartupException(notSpiffe + ", while other bundles of this server are SPIFFE bundles",
                    notSpiffe + ", while other bundles of this server are SPIFFE bundles. The SPIFFE starter cannot"
                    + " tell which bundle verified a client certificate, so it would trust SPIFFE IDs that another CA"
                    + " vouched for.", "Serve SPIFFE bundles only (spiffe or spiffe.ssl.bundles.<name>) or no SPIFFE"
                    + " bundle at all on this server, or set " + this.prefix + ".client-auth=none.");
        }
        if (this.authorizes.getAsBoolean()) {
            throw new SpiffeStartupException(notSpiffe + ", and spiffe.mtls.server authorizes callers by SPIFFE ID",
                    notSpiffe + ", and spiffe.mtls.server.allowed-ids, rules or a SpiffeAuthorizationPolicy authorize"
                    + " callers by SPIFFE ID. Only a SPIFFE bundle verifies a SPIFFE ID against its own trust domain,"
                    + " so these client certificates cannot identify SPIFFE callers.", "Set " + this.prefix + ".bundle"
                    + " (and every " + this.prefix + ".server-name-bundles entry) to spiffe or to a"
                    + " spiffe.ssl.bundles.<name> bundle, or remove the SPIFFE authorization of incoming requests.");
        }
        this.trust.distrust();
        log.info(notSpiffe + ": client certificates identify no SPIFFE caller in this application, so @SpiffePeer"
                + " and Spring Security's SPIFFE X.509 authentication refuse every caller");
    }

    // True for a SPIFFE bundle; otherwise records why the bundle is not one.
    private boolean classify(String name, String property, Map<String, String> others) {
        if (!StringUtils.hasText(name)) {
            others.put(property, property + " is not set (key store or certificate properties are not a SPIFFE"
                    + " bundle)");
            return false;
        }
        if (!isSpiffeBundle(name)) {
            others.put(property, property + "=" + name + " is not a SPIFFE bundle");
            return false;
        }
        return true;
    }

    private boolean isSpiffeBundle(String name) {
        SslBundles bundles = this.bundles.getIfAvailable();
        return StringUtils.hasText(name) && bundles != null && bundles.getBundle(name) instanceof SpiffeSslBundle;
    }
}
