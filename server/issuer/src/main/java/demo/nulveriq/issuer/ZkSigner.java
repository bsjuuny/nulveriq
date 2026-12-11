package demo.nulveriq.issuer;

import demo.nulveriq.common.ApiException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

/** The issuer's BBS signing process, next door. */
@Component
public class ZkSigner {
    private final RestClient http;
    private final String token;

    public ZkSigner(@Value("${nq.zk-signer-url}") String url, @Value("${nq.zk-signer-token}") String token) {
        var factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(2));
        factory.setReadTimeout(Duration.ofSeconds(5));
        this.http = RestClient.builder().baseUrl(url).requestFactory(factory).build();
        this.token = token;
    }

    /** Returns "signature" and "publicKey". */
    public Map<?, ?> sign(List<String> messages) {
        try {
            return http.post().uri("/sign").header("X-Signer-Token", token)
                    .body(Map.of("messages", messages)).retrieve().body(Map.class);
        } catch (RuntimeException e) {
            throw unavailable();
        }
    }

    public Map<?, ?> publicKey() {
        try {
            return http.get().uri("/public-key").retrieve().body(Map.class);
        } catch (RuntimeException e) {
            throw unavailable();
        }
    }

    private static ApiException unavailable() {
        return new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "zk_unavailable");
    }
}
