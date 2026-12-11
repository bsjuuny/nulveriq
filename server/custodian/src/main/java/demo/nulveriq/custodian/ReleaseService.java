package demo.nulveriq.custodian;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.HpkeKey;
import demo.nulveriq.common.Secrets;
import demo.nulveriq.common.SplitKey;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * The custodian's own rules, which hold even if the carrier is fully taken over: a few releases per order,
 * a limit per hour across all orders, and a record of every request. It never sees an address.
 */
@Service
public class ReleaseService {
    static final int MAX_PER_ORDER = 6; // the carrier shows an address 3 times going out and 3 times coming back

    private final HpkeKey key;
    private final JdbcTemplate db;
    private final Clock clock;
    private final int maxPerHour;

    public ReleaseService(HpkeKey key, JdbcTemplate db, Clock clock,
            @Value("${nq.release-limit-per-hour}") int maxPerHour) {
        this.key = key;
        this.db = db;
        this.clock = clock;
        this.maxPerHour = maxPerHour;
    }

    /** One at a time, so that parallel requests cannot both pass a count. */
    public synchronized String release(String shopOrigin, String orderRef, String enc, String sealed) {
        if (shopOrigin == null || shopOrigin.length() > 100 || orderRef == null || orderRef.length() > 40
                || enc == null || sealed == null || enc.length() > 200 || sealed.length() > 200) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_release");
        }
        byte[] half;
        try {
            // Opens only under the shop and order it was made for, so a request cannot be relabelled.
            half = key.open(enc, sealed, SplitKey.CUSTODIAN_INFO, SplitKey.aad(shopOrigin, orderRef));
        } catch (Exception e) {
            record(shopOrigin, orderRef, "cannot_open");
            throw new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "cannot_open");
        }
        Integer forOrder = db.queryForObject("SELECT COUNT(*) FROM releases "
                + "WHERE shop_origin = ? AND order_ref = ? AND outcome = 'released'", Integer.class, shopOrigin, orderRef);
        if (forOrder >= MAX_PER_ORDER) {
            record(shopOrigin, orderRef, "order_limit");
            throw new ApiException(HttpStatus.FORBIDDEN, "release_limit");
        }
        Integer lastHour = db.queryForObject("SELECT COUNT(*) FROM releases WHERE outcome = 'released' AND at > ?",
                Integer.class, Timestamp.from(clock.instant().minus(Duration.ofHours(1))));
        if (lastHour >= maxPerHour) {
            record(shopOrigin, orderRef, "hour_limit");
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "release_rate");
        }
        record(shopOrigin, orderRef, "released");
        return Secrets.b64(half);
    }

    private void record(String shopOrigin, String orderRef, String outcome) {
        db.update("INSERT INTO releases(shop_origin, order_ref, outcome, at) VALUES (?, ?, ?, ?)",
                shopOrigin, orderRef, outcome, Timestamp.from(clock.instant()));
    }
}
