package io.spiffe.springboot.jwt;

import com.nimbusds.jwt.SignedJWT;
import io.spiffe.exception.JwtSvidException;
import io.spiffe.springboot.core.exception.SpiffeIdentityException;
import io.spiffe.springboot.core.jwt.SpiffeJwtValidator;
import io.spiffe.springboot.jwt.internal.SpiffeJwtSvid;
import io.spiffe.svid.jwtsvid.JwtSvid;
import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;

import java.text.ParseException;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A JwtDecoder that accepts only JWT-SVIDs signed by a trust domain in the live SPIFFE JWT bundles.
 * <p>
 * Validation is delegated to {@link SpiffeJwtValidator}: signature against the current JWT bundles, expiry, audience,
 * then the allowed SPIFFE IDs. A token that fails validation yields a {@link BadJwtException} (an invalid bearer
 * token for Spring Security); a missing JWT bundle set or another identity source failure yields a plain
 * {@link JwtException}. Their messages are fixed, since Spring Security sends them to the caller: the reason is the
 * cause, and for a refused token it is also logged at DEBUG. On success, the returned {@link Jwt} carries the token's
 * header and the JWT-SVID claims, converted as Spring Security's own decoders do
 * ({@link MappedJwtClaimSetConverter#withDefaults}).
 */
public final class SpiffeJwtDecoder implements JwtDecoder {

    private static final Log log = LogFactory.getLog(SpiffeJwtDecoder.class);

    // The same claim conversion as Spring Security's own decoders: exp, iat and nbf become Instants, aud a list.
    private static final MappedJwtClaimSetConverter CLAIMS = MappedJwtClaimSetConverter.withDefaults(Map.of());

    // Every Unicode control character, NEL (U+0085) included, and the line and paragraph separators end a log line.
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cc}\\u2028\\u2029]");

    private final SpiffeJwtValidator validator;

    /**
     * Creates a decoder that validates tokens with the given validator.
     *
     * @param validator the JWT-SVID validator
     */
    public SpiffeJwtDecoder(SpiffeJwtValidator validator) {
        this.validator = validator;
    }

    @Override
    public Jwt decode(String token) throws JwtException {
        JwtSvid svid;
        try {
            svid = this.validator.validate(token);
        } catch (JwtSvidException ex) {
            // Spring Security sends the exception's message to the caller, and the validator's names what is accepted.
            if (log.isDebugEnabled()) {
                log.debug("Refused a JWT-SVID: " + CONTROL.matcher(String.valueOf(ex.getMessage())).replaceAll("?"));
            }
            throw new BadJwtException("invalid JWT-SVID", ex);
        } catch (SpiffeIdentityException ex) {
            throw new JwtException("JWT-SVIDs cannot be validated at the moment", ex);
        }
        Map<String, Object> headers;
        try {
            headers = SignedJWT.parse(token).getHeader().toJSONObject();
        } catch (ParseException ex) {
            throw new BadJwtException("cannot parse JWT-SVID header", ex);
        }
        Map<String, Object> claims = CLAIMS.convert(svid.getClaims());
        return new SpiffeJwtSvid(Jwt.withTokenValue(token).headers(h -> h.putAll(headers)).claims(c -> c.putAll(claims))
                .build());
    }
}
