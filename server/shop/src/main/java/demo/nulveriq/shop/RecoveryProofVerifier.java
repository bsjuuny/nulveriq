package demo.nulveriq.shop;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import demo.nulveriq.common.ApiException;
import java.time.Clock;
import java.util.Date;
import java.util.List;
import org.springframework.http.HttpStatus;

/** Checks one provider's statement and returns the shop-specific subject. Every failure looks the same. */
final class RecoveryProofVerifier {
    private final String audience;
    private final Clock clock;

    RecoveryProofVerifier(String audience, Clock clock) {
        this.audience = audience;
        this.clock = clock;
    }

    String verify(String token, String issuer, ECKey providerKey, String nonce) {
        try {
            SignedJWT jwt = SignedJWT.parse(token);
            if (!JWSAlgorithm.ES256.equals(jwt.getHeader().getAlgorithm())
                    || jwt.getHeader().getType() == null
                    || !"nq-recovery+jwt".equals(jwt.getHeader().getType().getType())
                    || !jwt.verify(new ECDSAVerifier(providerKey))) {
                throw rejected();
            }
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            Date expires = claims.getExpirationTime();
            if (!issuer.equals(claims.getIssuer())
                    || !List.of(audience).equals(claims.getAudience())
                    || !nonce.equals(claims.getStringClaim("nonce"))
                    || expires == null || !expires.toInstant().isAfter(clock.instant())
                    || claims.getSubject() == null) {
                throw rejected();
            }
            return claims.getSubject();
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            throw rejected();
        }
    }

    private static ApiException rejected() {
        return new ApiException(HttpStatus.UNAUTHORIZED, "recovery_rejected");
    }
}
