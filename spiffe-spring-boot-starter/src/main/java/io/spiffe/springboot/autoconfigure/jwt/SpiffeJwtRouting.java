package io.spiffe.springboot.autoconfigure.jwt;

import com.nimbusds.jose.Header;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.PlainHeader;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.JWTClaimsSet;

import java.text.ParseException;

/**
 * Decides, before any validation, whether a bearer token claims to be a JWT-SVID.
 * <p>
 * A JWT-SVID's {@code sub} claim is always a SPIFFE ID, so a token is routed to the SPIFFE decoder when its
 * unverified {@code sub} starts with {@code spiffe://}, and to the application's other decoder otherwise. The claim is
 * only used to choose a decoder. The chosen decoder then validates the whole token against its own keys, so a forged
 * {@code sub} gets a token nowhere: it is refused by the decoder it picked.
 * <p>
 * Only the header and payload segments are decoded, each once, and the signature is never touched; tokens are
 * classified as {@code JWTParser.parse} would, minus its repeated header parse.
 */
final class SpiffeJwtRouting {

    private static final String SPIFFE_SCHEME = "spiffe://";

    private SpiffeJwtRouting() {
    }

    /**
     * Returns whether {@code token} is a parseable JWT whose subject is a SPIFFE ID.
     *
     * @param token the bearer token, possibly not a JWT at all
     * @return {@code true} to send it to the SPIFFE decoder; {@code false} for anything else, unparseable tokens included
     */
    static boolean claimsToBeJwtSvid(String token) {
        try {
            String[] parts = token.split("\\.", -1);
            if (parts.length != 3) {
                return false;
            }
            // As JWTParser: a three-part JWE is malformed, and only an unsecured JWT has an empty signature part.
            Header header = Header.parse(new Base64URL(parts[0]));
            if (header instanceof JWEHeader || (header instanceof PlainHeader) != parts[2].isEmpty()) {
                return false;
            }
            String subject = JWTClaimsSet.parse(JSONObjectUtils.parse(new Base64URL(parts[1]).decodeToString()))
                    .getSubject();
            return subject != null && subject.regionMatches(true, 0, SPIFFE_SCHEME, 0, SPIFFE_SCHEME.length());
        } catch (ParseException | RuntimeException ex) {
            return false;
        }
    }
}
