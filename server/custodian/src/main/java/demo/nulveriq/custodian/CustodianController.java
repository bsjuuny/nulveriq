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
    public record Request(String shopOrigin, String orderRef, String enc, String share) {}

    private final ReleaseService releases;
    private final HpkeKey key;
    private final String carrierKey;

    public CustodianController(ReleaseService releases, HpkeKey key, @Value("${nq.carrier-key}") String carrierKey) {
        this.releases = releases;
        this.key = key;
        this.carrierKey = carrierKey;
    }

    /** The wallet reads the key here, directly from the custodian. */
    @GetMapping("/public-key")
    public Map<String, String> publicKey() {
        return Map.of("publicKey", key.publicKey());
    }

    @PostMapping("/release")
    public Map<String, String> release(@RequestHeader(value = "X-Carrier-Key", required = false) String given,
            @RequestBody Request body) {
        if (!Secrets.matches(carrierKey, given)) throw new ApiException(HttpStatus.UNAUTHORIZED, "carrier_required");
        return Map.of("share", releases.release(body.shopOrigin(), body.orderRef(), body.enc(), body.share()));
    }
}
