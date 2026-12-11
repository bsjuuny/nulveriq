package demo.nulveriq.carrier;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class CarrierController {
    public record Registration(String orderRef, String enc, String ciphertext) {}
    public record OrderReference(String orderRef) {}

    private final ShipmentService shipments;
    private final DeliveryCrypto crypto;
    private final String operatorToken;
    private final String shopAKey;
    private final String shopAOrigin;
    private final String shopBKey;
    private final String shopBOrigin;

    public CarrierController(ShipmentService shipments, DeliveryCrypto crypto,
            @Value("${nq.operator-token}") String operatorToken,
            @Value("${nq.shop-a-key}") String shopAKey, @Value("${nq.shop-a-origin}") String shopAOrigin,
            @Value("${nq.shop-b-key}") String shopBKey, @Value("${nq.shop-b-origin}") String shopBOrigin) {
        this.shipments = shipments;
        this.crypto = crypto;
        this.operatorToken = operatorToken;
        this.shopAKey = shopAKey;
        this.shopAOrigin = shopAOrigin;
        this.shopBKey = shopBKey;
        this.shopBOrigin = shopBOrigin;
    }

    /** The wallet reads the key here, directly from the carrier, never from a shop. */
    @GetMapping("/public-key")
    public Map<String, String> publicKey() {
        return Map.of("publicKey", crypto.publicKey());
    }

    @PostMapping("/shop/shipments")
    public void register(@RequestHeader(value = "X-Shop-Key", required = false) String key,
            @RequestBody Registration body) {
        shipments.register(shop(key), body.orderRef(), body.enc(), body.ciphertext());
    }

    /** "NONE" means the carrier never accepted this order. */
    @GetMapping("/shop/shipments/{orderRef}")
    public Map<String, String> status(@RequestHeader(value = "X-Shop-Key", required = false) String key,
            @PathVariable String orderRef) {
        return Map.of("status", shipments.status(shop(key), orderRef).orElse("NONE"));
    }

    @PostMapping("/shop/shipments/cancel")
    public void cancel(@RequestHeader(value = "X-Shop-Key", required = false) String key,
            @RequestBody OrderReference body) {
        shipments.cancel(shop(key), body.orderRef());
    }

    @PostMapping("/shop/shipments/return")
    public void requestReturn(@RequestHeader(value = "X-Shop-Key", required = false) String key,
            @RequestBody OrderReference body) {
        shipments.requestReturn(shop(key), body.orderRef());
    }

    @GetMapping("/operator/shipments")
    public List<Map<String, Object>> list(@RequestHeader(value = "X-Operator-Token", required = false) String token) {
        requireOperator(token);
        return shipments.list();
    }

    @PostMapping("/operator/shipments/{id}/reveal")
    public Map<String, String> reveal(@RequestHeader(value = "X-Operator-Token", required = false) String token,
            @PathVariable String id) {
        requireOperator(token);
        return Map.of("address", shipments.reveal(id));
    }

    @PostMapping("/operator/shipments/{id}/delivered")
    public void delivered(@RequestHeader(value = "X-Operator-Token", required = false) String token,
            @PathVariable String id) {
        requireOperator(token);
        shipments.delivered(id);
    }

    @PostMapping("/operator/shipments/{id}/returned")
    public void returned(@RequestHeader(value = "X-Operator-Token", required = false) String token,
            @PathVariable String id) {
        requireOperator(token);
        shipments.returned(id);
    }

    private void requireOperator(String token) {
        if (!Secrets.matches(operatorToken, token)) throw new ApiException(HttpStatus.UNAUTHORIZED, "operator_required");
    }

    private String shop(String key) {
        if (Secrets.matches(shopAKey, key)) return shopAOrigin;
        if (Secrets.matches(shopBKey, key)) return shopBOrigin;
        throw new ApiException(HttpStatus.UNAUTHORIZED, "shop_required");
    }
}
