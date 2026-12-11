package demo.nulveriq.shop;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import jakarta.servlet.http.HttpServletRequest;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/orders")
public class OrderController {
    private static final Map<String, Boolean> ADULT_ONLY_BY_ITEM = Map.of("mug", false, "wine", true);

    public record NewOrder(String item) {}
    /** Only ciphertext arrives here. The shop has no key that opens it. */
    public record Delivery(String enc, String ciphertext) {}

    private final JdbcTemplate db;
    private final CarrierClient carrier;
    private final Clock clock;

    public OrderController(JdbcTemplate db, CarrierClient carrier, Clock clock) {
        this.db = db;
        this.carrier = carrier;
        this.clock = clock;
    }

    /** Open orders are refreshed from the carrier first, which also repairs a response lost on the way. */
    @GetMapping
    public List<Map<String, Object>> list(HttpServletRequest request) {
        String user = SessionValues.requireUser(request);
        for (String open : db.queryForList(
                "SELECT order_ref FROM orders WHERE user_handle = ? AND status NOT IN ('CANCELLED', 'RETURNED')",
                String.class, user)) {
            if (!sync(open)) break; // an unreachable carrier must not stall the page once per order
        }
        return db.query("SELECT order_ref, item, status FROM orders WHERE user_handle = ? ORDER BY created_at DESC",
                (rs, n) -> Map.<String, Object>of("orderRef", rs.getString("order_ref"), "item", rs.getString("item"),
                        "status", rs.getString("status")),
                user);
    }

    @PostMapping
    public Map<String, String> create(@RequestBody NewOrder body, HttpServletRequest request) {
        String user = SessionValues.requireUser(request);
        Boolean adultOnly = body.item() == null ? null : ADULT_ONLY_BY_ITEM.get(body.item());
        if (adultOnly == null) throw new ApiException(HttpStatus.BAD_REQUEST, "unknown_item");
        if (adultOnly) {
            Object until = request.getSession().getAttribute(SessionValues.ADULT_UNTIL);
            if (!(until instanceof Instant limit) || !limit.isAfter(clock.instant())) {
                throw new ApiException(HttpStatus.FORBIDDEN, "age_proof_required");
            }
        }
        String orderRef = Secrets.randomToken();
        db.update("INSERT INTO orders(order_ref, user_handle, item, status, created_at) VALUES (?, ?, ?, 'NEW', ?)",
                orderRef, user, body.item(), Timestamp.from(clock.instant()));
        return Map.of("orderRef", orderRef);
    }

    /** The ciphertext is forwarded and not stored. */
    @PostMapping("/{orderRef}/delivery")
    public void delivery(@PathVariable String orderRef, @RequestBody Delivery body, HttpServletRequest request) {
        String user = SessionValues.requireUser(request);
        if (body.enc() == null || body.enc().length() > 200
                || body.ciphertext() == null || body.ciphertext().length() > 4000) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_delivery");
        }
        command(orderRef, user, "NEW", () -> carrier.register(orderRef, body.enc(), body.ciphertext()));
    }

    @PostMapping("/{orderRef}/cancel")
    public void cancel(@PathVariable String orderRef, HttpServletRequest request) {
        command(orderRef, SessionValues.requireUser(request), "SHIPPING", () -> carrier.cancel(orderRef));
    }

    /** A return reopens the carrier's access for a limited time. The address still never comes to the shop. */
    @PostMapping("/{orderRef}/return")
    public void requestReturn(@PathVariable String orderRef, HttpServletRequest request) {
        command(orderRef, SessionValues.requireUser(request), "DELIVERED", () -> carrier.requestReturn(orderRef));
    }

    /** The carrier decides whether the transition is allowed; the shop then copies whatever state it is in. */
    private void command(String orderRef, String user, String from, Runnable action) {
        requireStatus(orderRef, user, from);
        try {
            action.run();
        } catch (ApiException e) {
            sync(orderRef);
            throw e;
        }
        sync(orderRef);
    }

    /** Returns false when the carrier could not be asked. */
    private boolean sync(String orderRef) {
        String remote;
        try {
            remote = carrier.status(orderRef);
        } catch (ApiException unreachable) {
            return false; // keep the last known state and try again on the next read
        }
        if ("NONE".equals(remote)) return true;
        db.update("UPDATE orders SET status = ? WHERE order_ref = ?",
                "IN_TRANSIT".equals(remote) ? "SHIPPING" : remote, orderRef);
        return true;
    }

    private void requireStatus(String orderRef, String user, String status) {
        Integer owned = db.queryForObject("SELECT COUNT(*) FROM orders WHERE order_ref = ? AND user_handle = ?",
                Integer.class, orderRef, user);
        if (owned == null || owned == 0) throw new ApiException(HttpStatus.CONFLICT, "order_state");
        sync(orderRef);
        Integer count = db.queryForObject(
                "SELECT COUNT(*) FROM orders WHERE order_ref = ? AND user_handle = ? AND status = ?",
                Integer.class, orderRef, user, status);
        if (count == null || count == 0) throw new ApiException(HttpStatus.CONFLICT, "order_state");
    }
}
