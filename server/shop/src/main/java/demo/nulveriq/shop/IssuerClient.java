package demo.nulveriq.shop;

import com.nimbusds.jose.jwk.ECKey;
import demo.nulveriq.common.ApiException;
import java.time.Duration;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/**
 * The issuer is trusted because its URL is configured here; a signed trust list is not implemented.
 * The status list is fetched whole, and a failed fetch rejects the presentation.
 */
@Component
public class IssuerClient {
    private final RestClient http;
    private volatile String zkPublicKey;

    public IssuerClient(@Value("${nq.issuer-url}") String baseUrl) {
        this.http = restClient(baseUrl);
    }

    static RestClient restClient(String baseUrl) {
        var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(2));
        factory.setReadTimeout(Duration.ofSeconds(5));
        return RestClient.builder().baseUrl(baseUrl).requestFactory(factory).build();
    }

    public ECKey publicKey() {
        try {
            return ECKey.parse(get("/api/jwk"));
        } catch (java.text.ParseException e) {
            throw unavailable();
        }
    }

    /**
     * The issuer's BBS public key, base64url. Fetched once and kept, so the issuer does not see a request
     * each time someone proves their age this way.
     */
    public String zkPublicKey() {
        String key = zkPublicKey;
        if (key == null) zkPublicKey = key = (String) get("/api/zk/public-key").get("publicKey");
        return key;
    }

    public String statusList() {
        return (String) get("/api/status-list").get("token");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> get(String path) {
        try {
            return http.get().uri(path).retrieve().body(Map.class);
        } catch (RuntimeException e) {
            throw unavailable();
        }
    }

    private static ApiException unavailable() {
        return new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "issuer_unavailable");
    }
}
