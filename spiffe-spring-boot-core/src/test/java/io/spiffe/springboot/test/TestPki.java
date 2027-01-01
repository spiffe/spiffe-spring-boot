package io.spiffe.springboot.test;

import io.spiffe.bundle.x509bundle.X509Bundle;
import io.spiffe.bundle.x509bundle.X509BundleSet;
import io.spiffe.spiffeid.TrustDomain;
import io.spiffe.springboot.core.X509Snapshot;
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
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

/**
 * A throwaway SPIFFE trust domain CA that issues X.509-SVIDs shaped like SPIRE's.
 */
public final class TestPki {

    private static final AtomicLong SERIALS = new AtomicLong(System.currentTimeMillis());

    private final TrustDomain trustDomain;

    private final KeyPair caKeys;

    private final X509Certificate ca;

    private TestPki(String trustDomain) {
        try {
            this.trustDomain = TrustDomain.parse(trustDomain);
            this.caKeys = keyPair();
            X500Name name = new X500Name("CN=" + trustDomain + " test CA");
            Instant now = Instant.now();
            this.ca = sign(new JcaX509v3CertificateBuilder(name, serial(), Date.from(now.minus(Duration.ofDays(1))),
                    Date.from(now.plus(Duration.ofDays(365))), name, this.caKeys.getPublic())
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                    .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign))
                    .addExtension(Extension.subjectAlternativeName, false,
                            new GeneralNames(new GeneralName(GeneralName.uniformResourceIdentifier, "spiffe://" + trustDomain))));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public static TestPki forTrustDomain(String trustDomain) {
        return new TestPki(trustDomain);
    }

    public TrustDomain trustDomain() {
        return this.trustDomain;
    }

    public X509Certificate ca() {
        return this.ca;
    }

    public byte[] caDer() {
        try {
            return this.ca.getEncoded();
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    public String caPem() {
        return Pem.encode("CERTIFICATE", caDer());
    }

    public X509Bundle bundle() {
        return new X509Bundle(this.trustDomain, java.util.Set.of(this.ca));
    }

    /** An SVID valid from an hour ago to an hour from now. */
    public Issued issue(String spiffeId) {
        Instant now = Instant.now();
        return issue(spiffeId, now.minus(Duration.ofHours(1)), now.plus(Duration.ofHours(1)));
    }

    public Issued issue(String spiffeId, Instant notBefore, Instant notAfter) {
        return issue(notBefore, notAfter, new GeneralName(GeneralName.uniformResourceIdentifier, spiffeId));
    }

    /** An SVID that also names a host, as a company CA's server certificate might. */
    public Issued issueWithDnsSan(String spiffeId, String dnsName) {
        Instant now = Instant.now();
        return issue(now.minus(Duration.ofHours(1)), now.plus(Duration.ofHours(1)),
                new GeneralName(GeneralName.uniformResourceIdentifier, spiffeId),
                new GeneralName(GeneralName.dNSName, dnsName));
    }

    /** A leaf with a DNS SAN only, which is not an SVID at all. */
    public Issued issueWithoutUriSan() {
        Instant now = Instant.now();
        return issue(now.minus(Duration.ofHours(1)), now.plus(Duration.ofHours(1)),
                new GeneralName(GeneralName.dNSName, "not-an-svid.example"));
    }

    /** A leaf with these URI SANs, which is an SVID only for exactly one spiffe:// URI. */
    public Issued issueWithUriSans(String... uris) {
        Instant now = Instant.now();
        return issue(now.minus(Duration.ofHours(1)), now.plus(Duration.ofHours(1)), Arrays.stream(uris)
                .map(uri -> new GeneralName(GeneralName.uniformResourceIdentifier, uri)).toArray(GeneralName[]::new));
    }

    /** An SVID signed by an intermediate CA that expires at intermediateNotAfter: chain is leaf, intermediate. */
    public Issued issueViaIntermediate(String spiffeId, Instant intermediateNotAfter) {
        try {
            Instant now = Instant.now();
            KeyPair intermediateKeys = keyPair();
            X500Name intermediateName = new X500Name("CN=" + this.trustDomain + " test intermediate " + serial());
            X509Certificate intermediate = sign(new JcaX509v3CertificateBuilder(
                    new X500Name("CN=" + this.trustDomain + " test CA"), serial(),
                    Date.from(now.minus(Duration.ofHours(1))), Date.from(intermediateNotAfter), intermediateName,
                    intermediateKeys.getPublic())
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
                    .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign)),
                    this.caKeys.getPrivate());
            KeyPair keys = keyPair();
            X509Certificate leaf = sign(new JcaX509v3CertificateBuilder(intermediateName, serial(),
                    Date.from(now.minus(Duration.ofHours(1))), Date.from(now.plus(Duration.ofHours(1))),
                    new X500Name("O=SPIFFE"), keys.getPublic())
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
                    .addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature))
                    .addExtension(Extension.subjectAlternativeName, false, new GeneralNames(
                            new GeneralName(GeneralName.uniformResourceIdentifier, spiffeId))),
                    intermediateKeys.getPrivate());
            return new Issued(new X509Certificate[] { leaf, intermediate }, keys.getPrivate());
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    private Issued issue(Instant notBefore, Instant notAfter, GeneralName... sans) {
        try {
            KeyPair keys = keyPair();
            X509Certificate leaf = sign(new JcaX509v3CertificateBuilder(new X500Name("CN=" + this.trustDomain + " test CA"),
                    serial(), Date.from(notBefore), Date.from(notAfter), new X500Name("O=SPIFFE"), keys.getPublic())
                    .addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
                    .addExtension(Extension.keyUsage, true,
                            new KeyUsage(KeyUsage.digitalSignature | KeyUsage.keyEncipherment | KeyUsage.keyAgreement))
                    .addExtension(Extension.subjectAlternativeName, false, new GeneralNames(sans)));
            return new Issued(new X509Certificate[] { leaf }, keys.getPrivate());
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
        }
    }

    /** An SVID for spiffeId plus this CA's bundle and any federated ones, ready for a key or trust manager. */
    public X509Snapshot snapshot(String spiffeId, TestPki... federated) {
        List<X509Bundle> bundles = new ArrayList<>();
        bundles.add(bundle());
        for (TestPki other : federated) {
            bundles.add(other.bundle());
        }
        return new X509Snapshot(issue(spiffeId).toX509Svid(), X509BundleSet.of(bundles), Instant.now());
    }

    private X509Certificate sign(X509v3CertificateBuilder builder)
            throws OperatorCreationException, CertificateException {
        return sign(builder, this.caKeys.getPrivate());
    }

    private static X509Certificate sign(X509v3CertificateBuilder builder, PrivateKey key)
            throws OperatorCreationException, CertificateException {
        return new JcaX509CertificateConverter()
                .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(key)));
    }

    private static BigInteger serial() {
        return BigInteger.valueOf(SERIALS.incrementAndGet());
    }

    private static KeyPair keyPair() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    /** An issued leaf (chain[0]) and its private key. */
    public record Issued(X509Certificate[] chain, PrivateKey key) {

        @Override
        public boolean equals(Object other) {
            return other instanceof Issued issued && Arrays.equals(this.chain, issued.chain)
                    && Objects.equals(this.key, issued.key);
        }

        @Override
        public int hashCode() {
            return 31 * Arrays.hashCode(this.chain) + Objects.hashCode(this.key);
        }

        @Override
        public String toString() {
            return "Issued[" + leaf().getSubjectX500Principal() + ", serial " + leaf().getSerialNumber() + "]";
        }

        public X509Certificate leaf() {
            return this.chain[0];
        }

        public byte[] chainDer() {
            try {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                for (X509Certificate cert : this.chain) {
                    out.write(cert.getEncoded());
                }
                return out.toByteArray();
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        }

        public byte[] keyPkcs8() {
            return this.key.getEncoded();
        }

        public String chainPem() {
            StringBuilder out = new StringBuilder();
            for (X509Certificate cert : this.chain) {
                try {
                    out.append(Pem.encode("CERTIFICATE", cert.getEncoded()));
                } catch (Exception ex) {
                    throw new IllegalStateException(ex);
                }
            }
            return out.toString();
        }

        public String keyPem() {
            return Pem.encode("PRIVATE KEY", keyPkcs8());
        }

        public X509Svid toX509Svid() {
            try {
                return X509Svid.parseRaw(chainDer(), keyPkcs8());
            } catch (Exception ex) {
                throw new IllegalStateException(ex);
            }
        }

        public PublicKey publicKey() {
            return leaf().getPublicKey();
        }
    }

    /** Base64 lines between two markers. */
    public static final class Pem {

        private Pem() {
        }

        public static String encode(String label, byte[] der) {
            String body = java.util.Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(der);
            return "-----BEGIN " + label + "-----\n" + body + "\n-----END " + label + "-----\n";
        }
    }
}
