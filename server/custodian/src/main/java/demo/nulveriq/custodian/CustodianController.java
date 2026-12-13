package demo.nulveriq.custodian;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.HpkeKey;
import demo.nulveriq.common.Secrets;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class CustodianController {
    public record Request(String shopOrigin, String orderRef, String enc, String share, String purpose) {}
    public record Transition(String shopOrigin, String orderRef, String enc, String share, String purpose,
                             KeyLifecycle.Action action, long epoch) {}

    private final ApprovalBoundary approval;
    private final HpkeKey key;
    private final String carrierKey;

    public CustodianController(ApprovalBoundary approval, HpkeKey key, @Value("${nq.carrier-key}") String carrierKey) {
        this.approval = approval;
        this.key = key;
        this.carrierKey = carrierKey;
    }

    @GetMapping("/public-key")
    public Map<String, String> publicKey() {
        return Map.of("publicKey", key.publicKey());
    }

    @PostMapping("/release")
    public Map<String, String> release(@RequestHeader(value = "X-Carrier-Key", required = false) String given,
            @RequestBody Request body) {
        requireCarrier(given);
        // Existing client has no purpose field; it can only request delivery, never return implicitly.
        String purpose = body.purpose() == null ? "delivery" : body.purpose();
        return Map.of("share", approval.release(body.shopOrigin(), body.orderRef(), purpose, body.enc(), body.share()));
    }

    @PostMapping("/lifecycle")
    public Map<String, String> lifecycle(@RequestHeader(value = "X-Carrier-Key", required = false) String given,
            @RequestBody Transition body) {
        requireCarrier(given);
        // Carrier credential permits requesting a transition, not authorizing it.
        approval.transition(body.shopOrigin(), body.orderRef(), body.purpose(), body.action(), body.epoch(), body.enc(), body.share());
        return Map.of("status", "applied");
    }

    private void requireCarrier(String given) {
        if (!Secrets.matches(carrierKey, given)) throw new ApiException(HttpStatus.UNAUTHORIZED, "carrier_required");
    }
}
