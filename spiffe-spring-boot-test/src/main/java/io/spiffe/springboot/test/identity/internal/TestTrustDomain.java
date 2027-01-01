package io.spiffe.springboot.test.identity.internal;

import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.spiffeid.SpiffeId;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.svid.x509svid.X509Svid;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * A throwaway SPIFFE trust domain for tests: a self-signed CA that issues X.509-SVIDs and a key that signs JWT-SVIDs.
 * <p>
 * One instance is kept per trust domain for the life of the JVM, so every test context, MockMvc request and
 * WebTestClient exchange of a test run shares the same authorities. Not API: use
 * {@code io.spiffe.springboot.test.identity.SpiffeTestIdentitySource} instead.
 */
public final class TestTrustDomain {

    private static final Map<TrustDomain, TestTrustDomain> DOMAINS = new ConcurrentHashMap<>();

    private static final AtomicLong SERIALS = new AtomicLong(System.currentTimeMillis());

    private final TrustDomain trustDomain;

    private final KeyPair caKeys;

    private final X500Name caName;

    private final X509Certificate ca;

    private final KeyPair jwtKeys;

    private final String jwtKeyId = UUID.randomUUID().toString();

    private final Map<SpiffeId, X509Certificate[]> peerChains = new ConcurrentHashMap<>();

    private TestTrustDomain(TrustDomain trustDomain) {
        try {
            this.trustDomain = trustDomain;
            this.caKeys = keyPair();
            this.caName = new X500Name("CN=" + trustDomain.getName() + " test CA");
            Instant now = Instant.now();
            this.ca = sign(new JcaX509v3CertificateBuilder(this.caName, serial(),
                    Date.from(now.minus(Duration.ofDays(1))), Date.from(now.plus(Duration.ofDays(3650))), this.caName,
                    this.caKeys.getPublic())
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                    .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign))
                    .addExtension(Extension.subjectAlternativeName, false,
                            new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier,
                                    "spiffe://" + trustDomain.getName()))));
            this.jwtKeys = keyPair();
        } catch (Exception ex) {
            throw new IllegalStateException("Cannot create the test trust domain " + trustDomain, ex);
        }
    }

    /**
     * Returns the test trust domain of the given name, creating it on first use.
     *
     * @param trustDomain the trust domain
     * @return the shared test trust domain
     */
    public static TestTrustDomain of(TrustDomain trustDomain) {
        return DOMAINS.computeIfAbsent(trustDomain, TestTrustDomain::new);
    }

    /**
     * Returns the trust domain's authorities if a test of this JVM has used it, without creating them.
     *
     * @param trustDomain the trust domain
     * @return its authorities, or {@code null} when no test has used it
     */
    public static TestTrustDomain find(TrustDomain trustDomain) {
        return DOMAINS.get(trustDomain);
    }

    /**
     * Returns the X.509 bundle holding this trust domain's CA certificate.
     *
     * @return the X.509 bundle
     */
    public X509Bundle x509Bundle() {
        return new X509Bundle(this.trustDomain, Set.of(this.ca));
    }

    /**
     * Returns the JWT bundle holding this trust domain's JWT signing key.
     *
     * @return the JWT bundle
     */
    public JwtBundle jwtBundle() {
        return new JwtBundle(this.trustDomain, Map.of(this.jwtKeyId, this.jwtKeys.getPublic()));
    }

    /**
     * Issues a fresh X.509-SVID, valid from an hour ago to an hour from now.
     *
     * @param id the SPIFFE ID of the SVID, in this trust domain
     * @return the X.509-SVID with its private key
     */
    public X509Svid issue(SpiffeId id) {
        try {
            KeyPair keys = keyPair();
            X509Certificate leaf = leaf(id, keys);
            return X509Svid.parseRaw(leaf.getEncoded(), keys.getPrivate().getEncoded());
        } catch (Exception ex) {
            throw new IllegalStateException("Cannot issue a test X.509-SVID for " + id, ex);
        }
    }

    /**
     * Returns a client certificate chain for the given caller, issued once and reused until it nears expiry.
     *
     * @param id the caller's SPIFFE ID, in this trust domain
     * @return the chain, leaf first
     */
    public X509Certificate[] peerChain(SpiffeId id) {
        Date fresh = Date.from(Instant.now().plus(Duration.ofMinutes(5)));
        // Reissued near expiry, so a test run longer than the leaf's lifetime still presents a valid certificate.
        X509Certificate[] chain = this.peerChains.compute(id, (key, current) -> {
            if (current != null && current[0].getNotAfter().after(fresh)) {
                return current;
            }
            try {
                return new X509Certificate[] { leaf(key, keyPair()) };
            } catch (Exception ex) {
                throw new IllegalStateException("Cannot issue a test certificate for " + key, ex);
            }
        });
        return chain.clone();
    }

    /**
     * Signs a JWT-SVID with this trust domain's key.
     *
     * @param subject   the SPIFFE ID the token names
     * @param audiences the audiences of the token
     * @param ttl       how long the token stays valid
     * @return the signed, compact-serialized token
     */
    public String mintJwt(SpiffeId subject, List<String> audiences, Duration ttl) {
        try {
            long now = Instant.now().getEpochSecond();
            StringBuilder aud = new StringBuilder();
            for (String audience : audiences) {
                aud.append(aud.length() == 0 ? "" : ",").append(json(audience));
            }
            String header = "{\"alg\":\"ES256\",\"kid\":" + json(this.jwtKeyId) + ",\"typ\":\"JWT\"}";
            String claims = "{\"sub\":" + json(subject.toString()) + ",\"aud\":[" + aud + "],\"iat\":" + now
                    + ",\"exp\":" + (now + ttl.toSeconds()) + "}";
            String signingInput = base64Url(header.getBytes(StandardCharsets.UTF_8)) + "."
                    + base64Url(claims.getBytes(StandardCharsets.UTF_8));
            // JWS wants the raw r||s form of the ECDSA signature, not DER.
            Signature signature = Signature.getInstance("SHA256withECDSAinP1363Format");
            signature.initSign(this.jwtKeys.getPrivate());
            signature.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + base64Url(signature.sign());
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Cannot sign a test JWT-SVID for " + subject, ex);
        }
    }

    private X509Certificate leaf(SpiffeId id, KeyPair keys) throws Exception {
        Instant now = Instant.now();
        return sign(new JcaX509v3CertificateBuilder(this.caName, serial(),
                Date.from(now.minus(Duration.ofHours(1))), Date.from(now.plus(Duration.ofHours(1))),
                new X500Name("O=SPIFFE"), keys.getPublic())
                .addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
                .addExtension(Extension.keyUsage, true,
                        new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment | KeyUsage.keyAgreement))
                .addExtension(Extension.subjectAlternativeName, false,
                        new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, id.toString()))));
    }

    private X509Certificate sign(X509v3CertificateBuilder builder) throws Exception {
        return new JcaX509CertificateConverter()
                .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withECDSA")
                        .build(this.caKeys.getPrivate())));
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String json(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 0x20) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.append('"').toString();
    }

    private static BigInteger serial() {
        return BigInteger.valueOf(SERIALS.incrementAndGet());
    }

    private static KeyPair keyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }
}
