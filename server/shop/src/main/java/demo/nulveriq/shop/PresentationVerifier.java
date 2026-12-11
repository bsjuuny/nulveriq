package demo.nulveriq.shop;

import com.authlete.sd.Disclosure;
import com.authlete.sd.SDJWT;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;

/**
 * Verifies an "over 19" SD-JWT presentation with key binding. This is a minimal profile for the demo,
 * not an OpenID4VP implementation: flat claims only, and exactly one disclosure is accepted so the
 * shop refuses data it did not ask for.
 */
public class PresentationVerifier {
    static final String VCT = "urn:nulveriq:demo:age";
    private static final Duration SKEW = Duration.ofSeconds(60);
    private static final Duration MAX_PROOF_AGE = Duration.ofSeconds(120);

    private final String issuerId;
    private final String audience;
    private final Clock clock;

    public PresentationVerifier(String issuerId, String audience, Clock clock) {
        this.issuerId = issuerId;
        this.audience = audience;
        this.clock = clock;
    }

    /** Throws unless every check passes. */
    public void verify(String presentation, String expectedNonce, ECKey issuerKey, String statusListToken) {
        try {
            if (presentation == null || presentation.length() > 8000) throw rejected("malformed");
            SDJWT sdJwt = SDJWT.parse(presentation);
            if (sdJwt.getBindingJwt() == null) throw rejected("holder_binding_missing");

            SignedJWT credential = SignedJWT.parse(sdJwt.getCredentialJwt());
            requireSignature(credential, issuerKey, "dc+sd-jwt", "issuer_signature");
            JWTClaimsSet claims = credential.getJWTClaimsSet();
            Instant now = clock.instant();
            if (!issuerId.equals(claims.getIssuer())) throw rejected("untrusted_issuer");
            if (!VCT.equals(claims.getStringClaim("vct"))) throw rejected("wrong_credential_type");
            if (claims.getExpirationTime() == null || !claims.getExpirationTime().toInstant().isAfter(now)) {
                throw rejected("expired");
            }
            if (claims.getIssueTime() == null || claims.getIssueTime().toInstant().isAfter(now.plus(SKEW))) {
                throw rejected("not_yet_valid");
            }
            if (!"sha-256".equals(claims.getStringClaim("_sd_alg"))) throw rejected("unsupported_hash");

            List<Disclosure> disclosures = sdJwt.getDisclosures();
            if (disclosures.size() != 1) throw rejected("unexpected_disclosures");
            Disclosure disclosure = disclosures.get(0);
            List<String> digests = claims.getStringListClaim("_sd");
            if (digests == null || !digests.contains(disclosure.digest())) throw rejected("disclosure_not_signed");
            if (!"age_over_19".equals(disclosure.getClaimName())) throw rejected("unexpected_disclosures");
            if (!Boolean.TRUE.equals(disclosure.getClaimValue())) throw rejected("not_adult");

            Map<String, Object> cnf = claims.getJSONObjectClaim("cnf");
            @SuppressWarnings("unchecked")
            Map<String, Object> jwk = cnf == null ? null : (Map<String, Object>) cnf.get("jwk");
            if (jwk == null) throw rejected("holder_binding_missing");

            SignedJWT binding = SignedJWT.parse(sdJwt.getBindingJwt());
            requireSignature(binding, ECKey.parse(jwk), "kb+jwt", "holder_signature");
            JWTClaimsSet proof = binding.getJWTClaimsSet();
            if (!List.of(audience).equals(proof.getAudience())) throw rejected("wrong_audience");
            if (expectedNonce == null || !expectedNonce.equals(proof.getStringClaim("nonce"))) {
                throw rejected("wrong_nonce");
            }
            if (proof.getIssueTime() == null) throw rejected("stale_proof");
            Instant signedAt = proof.getIssueTime().toInstant();
            if (signedAt.isBefore(now.minus(MAX_PROOF_AGE)) || signedAt.isAfter(now.plus(SKEW))) {
                throw rejected("stale_proof");
            }
            String signedPart = presentation.substring(0, presentation.lastIndexOf('~') + 1);
            if (!Secrets.b64(Secrets.sha256(signedPart)).equals(proof.getStringClaim("sd_hash"))) {
                throw rejected("sd_hash_mismatch");
            }

            requireNotRevoked(statusListToken, issuerKey, claims.getIntegerClaim("status_index"), now);
        } catch (ApiException e) {
            throw e;
        } catch (Exception e) {
            // Parsing and library failures are all rejections.
            throw rejected("malformed");
        }
    }

    private void requireNotRevoked(String token, ECKey issuerKey, Integer index, Instant now) throws Exception {
        SignedJWT list = SignedJWT.parse(token);
        requireSignature(list, issuerKey, "nq-status+jwt", "status_unavailable");
        JWTClaimsSet claims = list.getJWTClaimsSet();
        if (!issuerId.equals(claims.getIssuer()) || claims.getExpirationTime() == null
                || claims.getExpirationTime().toInstant().isBefore(now.minus(SKEW))) {
            throw rejected("status_unavailable");
        }
        if (index == null || !(claims.getClaim("revoked") instanceof List<?> entries)) {
            throw rejected("status_unavailable");
        }
        if (entries.stream().anyMatch(e -> e instanceof Number n && n.longValue() == index.longValue())) {
            throw rejected("revoked");
        }
    }

    private static void requireSignature(SignedJWT jwt, ECKey key, String type, String code) throws Exception {
        if (!JWSAlgorithm.ES256.equals(jwt.getHeader().getAlgorithm())
                || !new JOSEObjectType(type).equals(jwt.getHeader().getType())
                || !jwt.verify(new ECDSAVerifier(key.toPublicJWK()))) {
            throw rejected(code);
        }
    }

    private static ApiException rejected(String code) {
        return new ApiException(HttpStatus.UNAUTHORIZED, code);
    }
}
