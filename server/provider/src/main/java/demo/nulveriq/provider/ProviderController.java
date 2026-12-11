package demo.nulveriq.provider;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.KeyFiles;
import demo.nulveriq.common.Secrets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * SIMULATION. A real provider verifies a SIM or a bank account; here whoever knows the possession code "has" it.
 * The statement it signs names the person only by a value that differs for every shop.
 */
@RestController
@RequestMapping("/api")
public class ProviderController {
    public record Attest(String code, String audience, String nonce) {}

    private final JdbcTemplate db;
    private final Clock clock;
    private final ECKey key;
    private final String issuer;
    private final List<String> shopOrigins;
    private final String ownerCode;
    private final String operatorToken;
    private final boolean labEnabled;

    public ProviderController(JdbcTemplate db, Clock clock,
            @Value("${nq.data-dir}") String dataDir, @Value("${nq.provider-id}") String providerId,
            @Value("${nq.shop-origins}") List<String> shopOrigins, @Value("${nq.owner-code}") String ownerCode,
            @Value("${nq.operator-token}") String operatorToken, @Value("${nq.lab-enabled}") boolean labEnabled) {
        this.labEnabled = labEnabled;
        this.db = db;
        this.clock = clock;
        this.key = KeyFiles.loadOrCreateEcKey(Path.of(dataDir, "signing-key.json"));
        this.issuer = "http://" + providerId + ".localhost";
        this.shopOrigins = shopOrigins;
        this.ownerCode = ownerCode;
        this.operatorToken = operatorToken;
        db.update("MERGE INTO subscribers(id, code_hash) KEY(id) VALUES ('owner', ?)", hash(ownerCode));
    }

    @GetMapping("/jwk")
    public Map<String, Object> jwk() {
        return key.toPublicJWK().toJSONObject();
    }

    @PostMapping("/attest")
    public Map<String, String> attest(@RequestBody Attest body) throws JOSEException {
        if (body.audience() == null || !shopOrigins.contains(body.audience())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "unknown_requester");
        }
        if (body.nonce() == null || body.nonce().isBlank() || body.nonce().length() > 100) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_request");
        }
        List<String> found = body.code() == null ? List.of()
                : db.queryForList("SELECT id FROM subscribers WHERE code_hash = ?", String.class, hash(body.code().strip()));
        if (found.isEmpty()) throw new ApiException(HttpStatus.UNAUTHORIZED, "wrong_code");

        Instant now = clock.instant();
        SignedJWT jwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("nq-recovery+jwt")).build(),
                new JWTClaimsSet.Builder()
                        .issuer(issuer)
                        .audience(body.audience())
                        .subject(pairwise(found.get(0), body.audience()))
                        .claim("nonce", body.nonce())
                        .issueTime(Date.from(now))
                        .expirationTime(Date.from(now.plus(Duration.ofMinutes(5))))
                        .build());
        jwt.sign(new ECDSASigner(key));
        return Map.of("token", jwt.serialize());
    }

    /** Lab only: the attacker takes over the victim's line or account (SIM swap, stolen bank login). */
    @PostMapping("/hijack")
    public Map<String, String> hijack(@RequestHeader(value = "X-Operator-Token", required = false) String token) {
        requireOperator(token);
        return Map.of("code", ownerCode);
    }

    /** Lab only: the attacker opens a NEW account in the victim's name using leaked personal data. */
    @PostMapping("/open-account")
    public Map<String, String> openAccount(@RequestHeader(value = "X-Operator-Token", required = false) String token) {
        requireOperator(token);
        String code = Secrets.randomToken();
        db.update("INSERT INTO subscribers(id, code_hash) VALUES (?, ?)", Secrets.randomToken(), hash(code));
        return Map.of("code", code);
    }

    /** INTENTIONALLY DANGEROUS endpoints: absent unless the lab is enabled. */
    private void requireOperator(String token) {
        if (!labEnabled) throw new ApiException(HttpStatus.NOT_FOUND, "not_found");
        if (!Secrets.matches(operatorToken, token)) throw new ApiException(HttpStatus.UNAUTHORIZED, "operator_required");
    }

    /** Same subscriber, same shop: same value. Another shop sees an unrelated one. */
    private String pairwise(String subscriberId, String audience) {
        return Secrets.b64(Secrets.sha256(key.getD() + "|" + subscriberId + "|" + audience));
    }

    private static String hash(String code) {
        return Secrets.b64(Secrets.sha256(code));
    }
}
