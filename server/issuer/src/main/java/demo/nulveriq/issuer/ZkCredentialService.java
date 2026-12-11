package demo.nulveriq.issuer;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.ZkAge;
import java.time.Clock;
import java.time.LocalDate;
import java.time.Period;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Issues BBS credentials for the zero-knowledge age proof. They carry no status index: a shop could only
 * check one by learning which entry it is. Instead they expire quickly and a revoked person gets no new one,
 * so a revocation takes effect when the last credential runs out.
 */
@Service
public class ZkCredentialService {
    public record Issued(List<String> messages, String signature, String publicKey, long expiresAt) {}

    private final ZkSigner signer;
    private final String issuerId;
    private final long slotSeconds;
    private final boolean labEnabled;
    private final JdbcTemplate db;
    private final Clock clock = Clock.systemUTC();

    public ZkCredentialService(ZkSigner signer, @Value("${nq.issuer-id}") String issuerId,
            @Value("${nq.zk-slot-seconds}") long slotSeconds, @Value("${nq.lab-enabled}") boolean labEnabled,
            JdbcTemplate db) {
        this.signer = signer;
        this.issuerId = issuerId;
        this.slotSeconds = slotSeconds;
        this.labEnabled = labEnabled;
        this.db = db;
    }

    /**
     * Everyone who asks within one time slot gets the same expiry, so the expiry shown to a shop narrows the
     * holder down only to that group. Lifetime is between one and two slots.
     */
    static long expiry(long nowSeconds, long slotSeconds) {
        return (nowSeconds / slotSeconds + 2) * slotSeconds;
    }

    public Issued issue(String personaId) {
        Persona persona = Persona.ALL.stream().filter(p -> p.id().equals(personaId)).findFirst()
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "unknown_persona"));
        requireNotRevoked(persona);

        long expiresAt = expiry(clock.instant().getEpochSecond(), slotSeconds);
        LocalDate today = LocalDate.ofInstant(clock.instant(), ZoneOffset.UTC);
        boolean adult = Period.between(persona.birthDate(), today).getYears() >= 19;
        List<String> messages = ZkAge.messages(issuerId, expiresAt, persona.name(), persona.birthDate().toString(), adult);

        Map<?, ?> signed = signer.sign(messages);
        // Checked again: a revocation that finished while this was being signed must not be followed by a
        // new credential. The expiry was fixed before this check, so nothing issued can outlast a later one.
        requireNotRevoked(persona);
        String signature = (String) signed.get("signature");
        // Lab only: plays an issuer that keeps everything it could later match against a shop's records.
        if (labEnabled) {
            db.update("INSERT INTO zk_issuances(persona_id, expires_at, signature) VALUES (?, ?, ?)",
                    persona.id(), expiresAt, signature);
        }
        return new Issued(messages, signature, (String) signed.get("publicKey"), expiresAt);
    }

    public Map<?, ?> publicKey() {
        return signer.publicKey();
    }

    private void requireNotRevoked(Persona persona) {
        Integer revoked = db.queryForObject("SELECT COUNT(*) FROM revoked_personas WHERE persona_id = ?",
                Integer.class, persona.id());
        if (revoked != null && revoked > 0) throw new ApiException(HttpStatus.FORBIDDEN, "revoked");
    }
}
