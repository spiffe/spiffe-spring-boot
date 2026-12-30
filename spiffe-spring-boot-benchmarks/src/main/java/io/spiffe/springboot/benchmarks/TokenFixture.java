package io.spiffe.springboot.benchmarks;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.spiffe.bundle.jwtbundle.JwtBundle;
import io.spiffe.bundle.jwtbundle.JwtBundleSet;
import io.spiffe.spiffeid.TrustDomain;

import java.security.PublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

/**
 * Signs JWT-SVIDs for the trust domain example.org with an ES256 or RS256 key, and publishes the matching bundle set.
 */
public final class TokenFixture {

    /** The SPIFFE ID the tokens are issued to. */
    public static final String SUBJECT = "spiffe://example.org/ns/shop/sa/web";

    /** The audience the tokens carry. */
    public static final String AUDIENCE = "spiffe://example.org/payments";

    private final JWSAlgorithm algorithm;

    private final String keyId;

    private final JWSSigner signer;

    private final JwtBundleSet bundles;

    /**
     * Creates a fixture with a new key.
     *
     * @param algorithm {@code ES256} or {@code RS256}
     * @throws Exception if the key cannot be generated
     */
    public TokenFixture(String algorithm) throws Exception {
        PublicKey publicKey;
        if ("RS256".equals(algorithm)) {
            RSAKey key = new RSAKeyGenerator(2048).keyID("rsa").generate();
            this.signer = new RSASSASigner(key);
            this.keyId = key.getKeyID();
            publicKey = key.toPublicKey();
        } else {
            ECKey key = new ECKeyGenerator(Curve.P_256).keyID("ec").generate();
            this.signer = new ECDSASigner(key);
            this.keyId = key.getKeyID();
            publicKey = key.toPublicKey();
        }
        this.algorithm = JWSAlgorithm.parse(algorithm);
        this.bundles = JwtBundleSet.of(List.of(new JwtBundle(TrustDomain.parse("example.org"),
                Map.of(this.keyId, publicKey))));
    }

    /**
     * Returns the JWT bundle set that verifies the fixture's tokens.
     *
     * @return the bundle set
     */
    public JwtBundleSet bundles() {
        return this.bundles;
    }

    /**
     * Signs a JWT-SVID valid for one hour.
     *
     * @param jti a unique token ID, so that every call can yield a distinct token
     * @return the compact-serialized token
     * @throws Exception if signing fails
     */
    public String mint(String jti) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder().subject(SUBJECT).audience(AUDIENCE).jwtID(jti)
                .issueTime(new Date()).expirationTime(Date.from(Instant.now().plus(Duration.ofHours(1)))).build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(this.algorithm).keyID(this.keyId).type(JOSEObjectType.JWT)
                .build(), claims);
        jwt.sign(this.signer);
        return jwt.serialize();
    }
}
