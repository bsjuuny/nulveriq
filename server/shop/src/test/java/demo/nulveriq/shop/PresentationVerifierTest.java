package demo.nulveriq.shop;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.authlete.sd.Disclosure;
import com.authlete.sd.SDObjectBuilder;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class PresentationVerifierTest {
    private static final Instant NOW = Instant.parse("2026-12-10T12:00:00Z");
    private static final String ISSUER = "http://issuer.localhost";
    private static final String SHOP = "http://shop-a.localhost:5201";

    private final ECKey issuer = key();
    private final ECKey holder = key();
    private final PresentationVerifier verifier = new PresentationVerifier(ISSUER, SHOP, Clock.fixed(NOW, ZoneOffset.UTC));

    /** Knobs for one presentation; the defaults describe a valid one. */
    private final class Case {
        ECKey signer = issuer;
        ECKey proofKey = holder;
        String audience = SHOP;
        String nonce = "n-1";
        boolean adult = true;
        boolean extraDisclosure = false;
        boolean forgedDisclosure = false;
        boolean binding = true;
        boolean wrongHash = false;
        Instant expires = NOW.plusSeconds(3600);
        Instant signedAt = NOW;

        String build() throws Exception {
            SDObjectBuilder builder = new SDObjectBuilder();
            Disclosure age = builder.putSDClaim("age_over_19", adult);
            Disclosure birth = builder.putSDClaim("birth_date", "1990-03-14");
            Map<String, Object> claims = new LinkedHashMap<>(builder.build(true));
            claims.put("iss", ISSUER);
            claims.put("vct", PresentationVerifier.VCT);
            claims.put("iat", NOW.minusSeconds(60).getEpochSecond());
            claims.put("exp", expires.getEpochSecond());
            claims.put("cnf", Map.of("jwk", holder.toPublicJWK().toJSONObject()));
            claims.put("status_index", 7);

            Disclosure shown = forgedDisclosure ? new Disclosure("age_over_19", Boolean.TRUE) : age;
            String presented = sign(signer, "dc+sd-jwt", JWTClaimsSet.parse(claims)) + "~" + shown.getDisclosure() + "~"
                    + (extraDisclosure ? birth.getDisclosure() + "~" : "");
            if (!binding) return presented;
            return presented + sign(proofKey, "kb+jwt", new JWTClaimsSet.Builder()
                    .audience(audience)
                    .claim("nonce", nonce)
                    .claim("sd_hash", Secrets.b64(Secrets.sha256(wrongHash ? "other" : presented)))
                    .issueTime(java.util.Date.from(signedAt))
                    .build());
        }
    }

    @Test
    void acceptsAValidPresentation() throws Exception {
        String presentation = new Case().build();
        assertDoesNotThrow(() -> verifier.verify(presentation, "n-1", issuer.toPublicJWK(), statusList(issuer, List.of())));
    }

    @Test
    void rejectsEveryBrokenBinding() throws Exception {
        expect("issuer_signature", c -> c.signer = key());
        expect("holder_signature", c -> c.proofKey = key());
        expect("holder_binding_missing", c -> c.binding = false);
        expect("wrong_audience", c -> c.audience = "http://lab.localhost:5205");
        expect("wrong_nonce", c -> c.nonce = "n-0");
        expect("sd_hash_mismatch", c -> c.wrongHash = true);
        expect("stale_proof", c -> c.signedAt = NOW.minusSeconds(600));
        expect("expired", c -> c.expires = NOW.minusSeconds(1));
        expect("not_adult", c -> c.adult = false);
        expect("unexpected_disclosures", c -> c.extraDisclosure = true);
        expect("disclosure_not_signed", c -> c.forgedDisclosure = true);
    }

    @Test
    void rejectsRevokedAndUnverifiableStatus() throws Exception {
        String presentation = new Case().build();
        assertEquals("revoked", code(presentation, statusList(issuer, List.of(7))));
        assertEquals("status_unavailable", code(presentation, statusList(key(), List.of())));
        assertEquals("malformed", code(presentation, "not-a-token"));
    }

    @Test
    void rejectsGarbage() {
        assertEquals("malformed", code("garbage", "x"));
        assertEquals("malformed", code(null, "x"));
    }

    private interface Change {
        void apply(Case c);
    }

    private void expect(String code, Change change) throws Exception {
        Case c = new Case();
        change.apply(c);
        assertEquals(code, code(c.build(), statusList(issuer, List.of())));
    }

    private String code(String presentation, String statusList) {
        return assertThrows(ApiException.class,
                () -> verifier.verify(presentation, "n-1", issuer.toPublicJWK(), statusList)).code();
    }

    private static String statusList(ECKey signer, List<Integer> revoked) throws Exception {
        return sign(signer, "nq-status+jwt", new JWTClaimsSet.Builder().issuer(ISSUER)
                .expirationTime(java.util.Date.from(NOW.plusSeconds(60))).claim("revoked", revoked).build());
    }

    private static String sign(ECKey key, String type, JWTClaimsSet claims) throws Exception {
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType(type)).build(), claims);
        jwt.sign(new ECDSASigner(key));
        return jwt.serialize();
    }

    private static ECKey key() {
        try {
            return new ECKeyGenerator(Curve.P_256).generate();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
