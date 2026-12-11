package demo.nulveriq.issuer;

import com.authlete.sd.Disclosure;
import com.authlete.sd.SDObjectBuilder;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.KeyFiles;
import demo.nulveriq.common.Secrets;
import java.nio.file.Path;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.Period;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

@Service
public class CredentialService {
    private static final int MAX_BATCH = 5;
    private static final Duration LIFETIME = Duration.ofDays(30);

    private final ECKey key;
    private final String issuerId;
    private final JdbcTemplate db;
    private final Clock clock = Clock.systemUTC();

    public CredentialService(@Value("${nq.data-dir}") String dataDir, @Value("${nq.issuer-id}") String issuerId,
            JdbcTemplate db) {
        this.key = KeyFiles.loadOrCreateEcKey(Path.of(dataDir, "issuer-key.json"));
        this.issuerId = issuerId;
        this.db = db;
    }

    public Map<String, Object> publicJwk() {
        return key.toPublicJWK().toJSONObject();
    }

    /**
     * One credential per holder key, so two verifiers never see the same key, signature or status index.
     * Timestamps are rounded to the day for the same reason.
     */
    public List<String> issue(String personaId, List<Map<String, Object>> holderKeys) {
        Persona persona = Persona.ALL.stream().filter(p -> p.id().equals(personaId)).findFirst()
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "unknown_persona"));
        if (holderKeys == null || holderKeys.isEmpty() || holderKeys.size() > MAX_BATCH) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_batch");
        }
        List<ECKey> keys = holderKeys.stream().map(CredentialService::parseHolderKey).toList();
        var thumbprints = new HashSet<String>();
        for (ECKey holder : keys) {
            try {
                if (!thumbprints.add(holder.computeThumbprint().toString())) {
                    throw new ApiException(HttpStatus.BAD_REQUEST, "reused_holder_key");
                }
            } catch (JOSEException e) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_holder_key");
            }
        }
        List<String> result = new ArrayList<>();
        for (ECKey holder : keys) result.add(sign(persona, holder));
        return result;
    }

    private static ECKey parseHolderKey(Map<String, Object> jwk) {
        try {
            ECKey parsed = ECKey.parse(jwk);
            if (parsed.isPrivate() || !Curve.P_256.equals(parsed.getCurve())) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_holder_key");
            }
            return parsed;
        } catch (ParseException | NullPointerException e) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_holder_key");
        }
    }

    private String sign(Persona persona, ECKey holder) {
        Instant today = clock.instant().truncatedTo(ChronoUnit.DAYS);
        int age = Period.between(persona.birthDate(), LocalDate.ofInstant(today, ZoneOffset.UTC)).getYears();

        SDObjectBuilder builder = new SDObjectBuilder();
        List<Disclosure> disclosures = new ArrayList<>();
        disclosures.add(builder.putSDClaim("name", persona.name()));
        disclosures.add(builder.putSDClaim("birth_date", persona.birthDate().toString()));
        disclosures.add(builder.putSDClaim("age_over_19", age >= 19));

        Map<String, Object> claims = new LinkedHashMap<>(builder.build(true));
        claims.put("iss", issuerId);
        claims.put("vct", "urn:nulveriq:demo:age");
        claims.put("iat", today.getEpochSecond());
        claims.put("exp", today.plus(LIFETIME).getEpochSecond());
        claims.put("cnf", Map.of("jwk", holder.toPublicJWK().toJSONObject()));
        claims.put("status_index", reserveStatusIndex(persona.id()));

        try {
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("dc+sd-jwt")).keyID(key.getKeyID()).build(),
                    JWTClaimsSet.parse(claims));
            jwt.sign(new ECDSASigner(key));
            StringBuilder compact = new StringBuilder(jwt.serialize()).append('~');
            disclosures.forEach(d -> compact.append(d.getDisclosure()).append('~'));
            return compact.toString();
        } catch (ParseException | JOSEException e) {
            throw new IllegalStateException("credential signing failed", e);
        }
    }

    private int reserveStatusIndex(String personaId) {
        for (int attempt = 0; attempt < 20; attempt++) {
            int index = java.nio.ByteBuffer.wrap(Secrets.randomBytes(4)).getInt() >>> 1;
            try {
                db.update("INSERT INTO credentials(status_index, persona_id) VALUES (?, ?)", index, personaId);
                return index;
            } catch (DuplicateKeyException collision) {
                // pick another index
            }
        }
        throw new IllegalStateException("no free status index");
    }

    /** The whole revocation list is signed and downloaded, so the issuer never learns which entry was checked. */
    public String statusList() {
        Instant now = clock.instant();
        List<Integer> revoked = db.queryForList(
                "SELECT status_index FROM credentials WHERE revoked ORDER BY status_index", Integer.class);
        try {
            SignedJWT jwt = new SignedJWT(
                    new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("nq-status+jwt")).keyID(key.getKeyID()).build(),
                    new JWTClaimsSet.Builder().issuer(issuerId).issueTime(Date.from(now))
                            .expirationTime(Date.from(now.plusSeconds(60))).claim("revoked", revoked).build());
            jwt.sign(new ECDSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("status list signing failed", e);
        }
    }

    /** Also stops new zero-knowledge credentials, which have no entry on the status list. */
    public int revoke(String personaId) {
        if (Persona.ALL.stream().anyMatch(p -> p.id().equals(personaId))) {
            db.update("MERGE INTO revoked_personas(persona_id) KEY(persona_id) VALUES (?)", personaId);
        }
        return db.update("UPDATE credentials SET revoked = TRUE WHERE persona_id = ? AND NOT revoked", personaId);
    }
}
