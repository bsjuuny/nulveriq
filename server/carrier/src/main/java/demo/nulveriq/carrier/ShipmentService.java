package demo.nulveriq.carrier;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

/**
 * The carrier owns the delivery state; shops read it.
 * IN_TRANSIT -> DELIVERED -> RETURNING -> RETURNED, or IN_TRANSIT -> CANCELLED.
 * An address can be opened only while IN_TRANSIT or RETURNING, a few times per leg, before expiry.
 * Commands that were already applied succeed again, so a shop can safely retry after a lost response.
 */
@Service
public class ShipmentService {
    static final int MAX_VIEWS = 3;
    static final Duration TRANSIT_WINDOW = Duration.ofDays(7);
    static final Duration RETURN_WINDOW = Duration.ofDays(14);

    private final JdbcTemplate db;
    private final DeliveryCrypto crypto;
    private final Clock clock;

    public ShipmentService(JdbcTemplate db, DeliveryCrypto crypto, Clock clock) {
        this.db = db;
        this.crypto = crypto;
        this.clock = clock;
    }

    public void register(String shopOrigin, String orderRef, String enc, String ciphertext) {
        if (orderRef == null || !orderRef.matches("[A-Za-z0-9_-]{16,40}")
                || enc == null || enc.length() > 200 || ciphertext == null || ciphertext.length() > 4000
                || !DeliveryCrypto.wellFormed(ciphertext)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_shipment");
        }
        try {
            db.update("INSERT INTO shipments(id, shop_origin, order_ref, enc, ciphertext, status, expires_at) "
                    + "VALUES (?, ?, ?, ?, ?, 'IN_TRANSIT', ?)",
                    Secrets.randomToken(), shopOrigin, orderRef, enc, ciphertext, after(TRANSIT_WINDOW));
        } catch (DuplicateKeyException e) {
            Integer identical = db.queryForObject("SELECT COUNT(*) FROM shipments "
                    + "WHERE shop_origin = ? AND order_ref = ? AND enc = ? AND ciphertext = ?",
                    Integer.class, shopOrigin, orderRef, enc, ciphertext);
            if (identical == null || identical != 1) throw new ApiException(HttpStatus.CONFLICT, "already_registered");
        }
    }

    public Optional<String> status(String shopOrigin, String orderRef) {
        return db.queryForList("SELECT status FROM shipments WHERE shop_origin = ? AND order_ref = ?",
                String.class, shopOrigin, orderRef).stream().findFirst();
    }

    public List<Map<String, Object>> list() {
        purge();
        return db.query("SELECT id, shop_origin, order_ref, status, views, expires_at, ciphertext IS NOT NULL AS has_data "
                + "FROM shipments ORDER BY expires_at DESC",
                (rs, n) -> Map.<String, Object>of(
                        "id", rs.getString("id"), "shop", rs.getString("shop_origin"),
                        "orderRef", rs.getString("order_ref"), "status", rs.getString("status"),
                        "views", rs.getInt("views"), "expiresAt", rs.getTimestamp("expires_at").toInstant().toString(),
                        "hasData", rs.getBoolean("has_data")));
    }

    /** The view is counted before decrypting, in one conditional update, so parallel requests cannot exceed the limit. */
    public String reveal(String id) {
        int allowed = db.update("UPDATE shipments SET views = views + 1 WHERE id = ? AND views < ? AND expires_at > ? "
                + "AND status IN ('IN_TRANSIT', 'RETURNING') AND ciphertext IS NOT NULL", id, MAX_VIEWS, now());
        if (allowed != 1) throw new ApiException(HttpStatus.FORBIDDEN, "access_closed");
        Map<String, Object> row = db.queryForMap(
                "SELECT shop_origin, order_ref, enc, ciphertext, status FROM shipments WHERE id = ?", id);
        try {
            return crypto.open((String) row.get("ENC"), (String) row.get("CIPHERTEXT"),
                    (String) row.get("SHOP_ORIGIN"), (String) row.get("ORDER_REF"));
        } catch (ApiException refused) {
            // The custodian refused or did not answer: nothing was shown, so the view is given back.
            // Not if the parcel has moved on meanwhile: a return starts its own count.
            db.update("UPDATE shipments SET views = views - 1 WHERE id = ? AND status = ? AND views > 0",
                    id, row.get("STATUS"));
            throw refused;
        } catch (Exception e) {
            throw new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "cannot_decrypt");
        }
    }

    /**
     * Handed to the customer: access closes. A late delivery is still recorded, because expiry limits access to
     * the address, not what happened to the parcel; the expired data is dropped, so no return can reopen it.
     */
    public void delivered(String id) {
        var asOf = now(); // one instant for both columns, so they are kept or dropped together
        int updated = db.update("UPDATE shipments SET status = 'DELIVERED', "
                + "enc = CASE WHEN expires_at > ? THEN enc END, "
                + "ciphertext = CASE WHEN expires_at > ? THEN ciphertext END, expires_at = ? "
                + "WHERE id = ? AND status = 'IN_TRANSIT'", asOf, asOf, after(RETURN_WINDOW), id);
        if (updated != 1 && !isIn(id, "DELIVERED")) require(updated);
    }

    /**
     * The returned parcel arrived back: the data is deleted. This is its own command so that a stale
     * "delivered" click can never destroy an address that a return still needs.
     */
    public void returned(String id) {
        int updated = db.update("UPDATE shipments SET status = 'RETURNED', enc = NULL, ciphertext = NULL "
                + "WHERE id = ? AND status = 'RETURNING'", id);
        if (updated != 1 && !isIn(id, "RETURNED")) require(updated);
    }

    private boolean isIn(String id, String status) {
        Integer count = db.queryForObject("SELECT COUNT(*) FROM shipments WHERE id = ? AND status = ?",
                Integer.class, id, status);
        return count != null && count == 1;
    }

    /** Only before delivery. A delivered parcel goes through a return instead. */
    public void cancel(String shopOrigin, String orderRef) {
        int updated = db.update("UPDATE shipments SET status = 'CANCELLED', enc = NULL, ciphertext = NULL "
                + "WHERE shop_origin = ? AND order_ref = ? AND status = 'IN_TRANSIT'", shopOrigin, orderRef);
        if (updated != 1 && !status(shopOrigin, orderRef).equals(Optional.of("CANCELLED"))) require(updated);
    }

    /** Reopens access once: only a DELIVERED parcel qualifies, and a finished return ends in RETURNED. */
    public void requestReturn(String shopOrigin, String orderRef) {
        int updated = db.update("UPDATE shipments SET status = 'RETURNING', views = 0, expires_at = ? "
                + "WHERE shop_origin = ? AND order_ref = ? AND status = 'DELIVERED' "
                + "AND expires_at > ? AND ciphertext IS NOT NULL",
                after(RETURN_WINDOW), shopOrigin, orderRef, now());
        if (updated != 1 && !status(shopOrigin, orderRef).equals(Optional.of("RETURNING"))) require(updated);
    }

    @Scheduled(fixedDelay = 60_000)
    public void purge() {
        db.update("UPDATE shipments SET enc = NULL, ciphertext = NULL WHERE expires_at <= ? AND ciphertext IS NOT NULL",
                now());
    }

    private static void require(int updated) {
        if (updated != 1) throw new ApiException(HttpStatus.CONFLICT, "shipment_state");
    }

    private Timestamp now() {
        return Timestamp.from(clock.instant());
    }

    private Timestamp after(Duration duration) {
        return Timestamp.from(clock.instant().plus(duration));
    }
}
