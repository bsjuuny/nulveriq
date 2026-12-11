package demo.nulveriq.shop;

import com.nimbusds.jose.jwk.ECKey;
import demo.nulveriq.common.ApiException;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/** Fetches the telecom and bank signing keys from their configured addresses. A failed fetch rejects. */
@Component
public class ProviderClient {
    private final String telecomUrl;
    private final String bankUrl;

    public ProviderClient(@Value("${nq.telecom-url}") String telecomUrl, @Value("${nq.bank-url}") String bankUrl) {
        this.telecomUrl = telecomUrl;
        this.bankUrl = bankUrl;
    }

    public ECKey telecomKey() {
        return key(telecomUrl);
    }

    public ECKey bankKey() {
        return key(bankUrl);
    }

    @SuppressWarnings("unchecked")
    private static ECKey key(String baseUrl) {
        try {
            Map<String, Object> jwk = IssuerClient.restClient(baseUrl).get().uri("/api/jwk").retrieve().body(Map.class);
            return ECKey.parse(jwk);
        } catch (Exception e) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "provider_unavailable");
        }
    }
}
