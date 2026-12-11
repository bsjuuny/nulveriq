package demo.nulveriq.carrier;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import java.time.Duration;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

/** No answer means no address: there is no fallback. */
@Component
public class CustodianClient implements DeliveryCrypto.Custodian {
    private final RestClient http;
    private final String key;

    public CustodianClient(@Value("${nq.custodian-url}") String url, @Value("${nq.custodian-key}") String key) {
        var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(2));
        factory.setReadTimeout(Duration.ofSeconds(5));
        this.http = RestClient.builder().baseUrl(url).requestFactory(factory).build();
        this.key = key;
    }

    @Override
    public byte[] release(String shopOrigin, String orderRef, String enc, String sealed) {
        try {
            Map<?, ?> answer = http.post().uri("/api/release").header("X-Carrier-Key", key)
                    .body(Map.of("shopOrigin", shopOrigin, "orderRef", orderRef, "enc", enc, "share", sealed))
                    .retrieve().body(Map.class);
            return Secrets.unb64((String) answer.get("share"));
        } catch (RestClientResponseException e) {
            int status = e.getStatusCode().value();
            if (status == 403) throw new ApiException(HttpStatus.FORBIDDEN, "release_limit");
            if (status == 429) throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "release_rate");
            if (status == 422) throw new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "cannot_decrypt");
            throw unavailable();
        } catch (RuntimeException e) {
            throw unavailable();
        }
    }

    private static ApiException unavailable() {
        return new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "custodian_unavailable");
    }
}
