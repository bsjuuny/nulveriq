package demo.nulveriq.shop;

import demo.nulveriq.common.ApiException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Recovery for someone who lost every passkey. Both a telecom and the bank account linked beforehand must
 * agree, and the new passkey stays unusable for a waiting period during which any signed-in device can cancel.
 * A request cannot be replaced while one is waiting, so nobody can keep resetting the timer.
 * This object is also the one lock for every change to who can get into an account (one process per shop),
 * so activation, cancel, adding and revoking passkeys cannot interleave.
 */
@Service
public class RecoveryService {
    private static final Duration CEREMONY = Duration.ofMinutes(5);

    private record Ceremony(String holder, Instant until) {}

    /** In memory like the sessions that own them. */
    private final Map<String, Ceremony> ceremonies = new HashMap<>();
    private final JdbcTemplate db;
    private final TransactionTemplate tx;
    private final Clock clock;
    private final Duration delay;

    public RecoveryService(JdbcTemplate db, TransactionTemplate tx, Clock clock,
            @Value("${nq.recovery-delay}") Duration delay) {
        this.db = db;
        this.tx = tx;
        this.clock = clock;
        this.delay = delay;
    }

    /** Whether this passkey still belongs to this user. The same ID under another account does not count. */
    public synchronized boolean holds(String user, String credentialId) {
        activateDue();
        return db.queryForObject("SELECT COUNT(*) FROM credentials WHERE credential_id = ? AND user_handle = ?",
                Integer.class, credentialId, user) == 1;
    }

    /**
     * Runs a change on behalf of a session, checking again inside the lock that the passkey which opened it
     * has not been revoked or replaced while the request was on its way.
     */
    public synchronized void whileHolding(String user, String credentialId, Runnable change) {
        if (!holds(user, credentialId)) throw new ApiException(HttpStatus.UNAUTHORIZED, "login_required");
        change.run();
    }

    /** One pair of factors recovers one account; linking again also drops a request made with the old pair. */
    public synchronized void link(String user, String telecomSubject, String bankSubject) {
        try {
            db.update("MERGE INTO recovery_links(user_handle, telecom_subject, bank_subject) KEY(user_handle) VALUES (?, ?, ?)",
                    user, telecomSubject, bankSubject);
        } catch (DuplicateKeyException e) {
            throw new ApiException(HttpStatus.CONFLICT, "factors_in_use");
        }
        db.update("DELETE FROM pending_recoveries WHERE user_handle = ?", user);
        ceremonies.remove(user); // permissions earned before this save are void, even for the same pair
    }

    public boolean isLinked(String user) {
        return db.queryForObject("SELECT COUNT(*) FROM recovery_links WHERE user_handle = ?", Integer.class, user) > 0;
    }

    /** Both subjects must belong to the same account. One matching factor is the same as none. */
    public List<String> accountsFor(String telecomSubject, String bankSubject) {
        return db.queryForList("SELECT user_handle FROM recovery_links WHERE telecom_subject = ? AND bank_subject = ?",
                String.class, telecomSubject, bankSubject);
    }

    /**
     * Gives one session (the holder) the only permission to create a recovery passkey for the account that
     * these two factors are linked to, and returns that account. The lookup and the reservation happen in one
     * step, so saving new factors cannot slip in between. While a permission is out nobody gets another one,
     * not even the same session: two prompts on one device would overwrite each other's passkey.
     */
    public synchronized String reserve(String telecomSubject, String bankSubject, String holder) {
        List<String> accounts = accountsFor(telecomSubject, bankSubject);
        if (accounts.size() != 1) throw new ApiException(HttpStatus.UNAUTHORIZED, "recovery_rejected");
        String user = accounts.get(0);
        if (pendingActivation(user).isPresent()) throw new ApiException(HttpStatus.CONFLICT, "recovery_pending");
        Ceremony current = ceremonies.get(user);
        if (current != null && clock.instant().isBefore(current.until())) {
            throw new ApiException(HttpStatus.CONFLICT, "recovery_in_progress");
        }
        ceremonies.put(user, new Ceremony(holder, clock.instant().plus(CEREMONY)));
        return user;
    }

    /** The holder gives up, for example because the prompt was dismissed, so that it can be tried again. */
    public synchronized void release(String holder) {
        ceremonies.values().removeIf(ceremony -> ceremony.holder().equals(holder));
    }

    public synchronized Instant request(String user, String holder, String credentialId, String publicKeyCose,
            long signCount) {
        Ceremony current = ceremonies.get(user);
        if (current == null || !current.holder().equals(holder) || !clock.instant().isBefore(current.until())) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "recovery_rejected");
        }
        ceremonies.remove(user);
        if (pendingActivation(user).isPresent()) throw new ApiException(HttpStatus.CONFLICT, "recovery_pending");
        Instant activatesAt = clock.instant().plus(delay);
        db.update("INSERT INTO pending_recoveries(user_handle, credential_id, public_key_cose, sign_count, activates_at) "
                + "VALUES (?, ?, ?, ?, ?)", user, credentialId, publicKeyCose, signCount, Timestamp.from(activatesAt));
        return activatesAt;
    }

    public synchronized Optional<Instant> pendingActivation(String user) {
        activateDue();
        return db.query("SELECT activates_at FROM pending_recoveries WHERE user_handle = ?",
                (rs, n) -> rs.getTimestamp(1).toInstant(), user).stream().findFirst();
    }

    public synchronized void cancel(String user) {
        activateDue();
        if (db.update("DELETE FROM pending_recoveries WHERE user_handle = ?", user) != 1) {
            throw new ApiException(HttpStatus.CONFLICT, "nothing_to_cancel");
        }
    }

    /** Once the wait is over the new passkey replaces all earlier ones, which are assumed lost. */
    public synchronized void activateDue() {
        for (Map<String, Object> due : db.queryForList(
                "SELECT user_handle, credential_id, public_key_cose, sign_count FROM pending_recoveries "
                        + "WHERE activates_at <= ?", Timestamp.from(clock.instant()))) {
            // Someone registered the same credential ID meanwhile: drop this request instead of failing every login.
            if (db.queryForObject("SELECT COUNT(*) FROM credentials WHERE credential_id = ? AND user_handle <> ?",
                    Integer.class, due.get("credential_id"), due.get("user_handle")) > 0) {
                db.update("DELETE FROM pending_recoveries WHERE user_handle = ?", due.get("user_handle"));
                continue;
            }
            tx.executeWithoutResult(status -> {
                db.update("DELETE FROM credentials WHERE user_handle = ?", due.get("user_handle"));
                db.update("INSERT INTO credentials(credential_id, user_handle, public_key_cose, sign_count) VALUES (?, ?, ?, ?)",
                        due.get("credential_id"), due.get("user_handle"), due.get("public_key_cose"), due.get("sign_count"));
                db.update("DELETE FROM pending_recoveries WHERE user_handle = ?", due.get("user_handle"));
            });
        }
    }
}
