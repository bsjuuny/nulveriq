package demo.nulveriq.shop;

import demo.nulveriq.common.ApiException;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

@Component
public class CarrierClient {
    private final RestClient http;
    private final String key;

    public CarrierClient(@Value("${nq.carrier-url}") String baseUrl, @Value("${nq.carrier-key}") String key) {
        this.http = IssuerClient.restClient(baseUrl);
        this.key = key;
    }

    public void register(String orderRef, String enc, String ciphertext) {
        post("/api/shop/shipments", Map.of("orderRef", orderRef, "enc", enc, "ciphertext", ciphertext));
    }

    public void cancel(String orderRef) {
        post("/api/shop/shipments/cancel", Map.of("orderRef", orderRef));
    }

    public void requestReturn(String orderRef) {
        post("/api/shop/shipments/return", Map.of("orderRef", orderRef));
    }

    public String status(String orderRef) {
        try {
            Map<?, ?> body = http.get().uri("/api/shop/shipments/{ref}", orderRef).header("X-Shop-Key", key)
                    .retrieve().body(Map.class);
            return (String) body.get("status");
        } catch (RuntimeException e) {
            throw new ApiException(HttpStatus.BAD_GATEWAY, "carrier_rejected");
        }
    }

    private void post(String path, Map<String, String> body) {
        try {
            http.post().uri(path).header("X-Shop-Key", key).body(body).retrieve().toBodilessEntity();
        } catch (RuntimeException e) {
            throw new ApiException(HttpStatus.BAD_GATEWAY, "carrier_rejected");
        }
    }
}
