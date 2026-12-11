package demo.nulveriq.shop;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.function.Predicate;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.client.RestClient;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/age")
public class AgeController {
    private static final Duration ADULT_FOR = Duration.ofMinutes(10);

    public record Presentation(String presentation) {}
    public record ZkPresentation(String proof, Long expiresAt) {}

    private final PresentationVerifier verifier;
    private final IssuerClient issuer;
    private final Clock clock;
    private final ZkVerifier zkVerifier;
    private final JdbcTemplate db;
    private final boolean labEnabled;

    public AgeController(IssuerClient issuer, Clock clock, @Value("${nq.issuer-id}") String issuerId,
            @Value("${nq.public-origin}") String origin, @Value("${nq.zk-verifier-url}") String zkVerifierUrl,
            @Value("${nq.lab-enabled}") boolean labEnabled, JdbcTemplate db) {
        this.verifier = new PresentationVerifier(issuerId, origin, clock);
        this.zkVerifier = new ZkVerifier(issuerId, origin, clock, sidecar(zkVerifierUrl));
        this.issuer = issuer;
        this.clock = clock;
        this.db = db;
        this.labEnabled = labEnabled;
    }

    @PostMapping("/request")
    public Map<String, String> request(HttpServletRequest request) {
        SessionValues.requireUser(request);
        String nonce = Secrets.randomToken();
        request.getSession().setAttribute(SessionValues.AGE_NONCE, nonce);
        return Map.of("nonce", nonce);
    }

    private static Predicate<Map<String, Object>> sidecar(String url) {
        RestClient http = IssuerClient.restClient(url);
        return request -> {
            try {
                return Boolean.TRUE.equals(http.post().uri("/verify").body(request).retrieve().body(Map.class).get("valid"));
            } catch (RuntimeException e) {
                throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "zk_unavailable");
            }
        };
    }

    /** Only the fact "verified in this session" is kept (the lab additionally records what was received). */
    @PostMapping("/verify")
    public Map<String, Boolean> verify(@RequestBody Presentation body, HttpServletRequest request) {
        SessionValues.requireUser(request);
        String nonce = SessionValues.consume(request, SessionValues.AGE_NONCE, String.class);
        try {
            verifier.verify(body.presentation(), nonce, issuer.publicKey(), issuer.statusList());
        } catch (ApiException e) {
            // Evidence that the holder is not eligible withdraws an earlier pass; a bad or replayed proof does not.
            if (e.code().equals("not_adult") || e.code().equals("revoked")) {
                request.getSession().removeAttribute(SessionValues.ADULT_UNTIL);
            }
            throw e;
        }
        request.getSession().setAttribute(SessionValues.ADULT_UNTIL, clock.instant().plus(ADULT_FOR));
        capture("sdjwt", body.presentation());
        return Map.of("adult", true);
    }

    /** The zero-knowledge route: no holder key and no serial number. Only the expiry repeats between presentations. */
    @PostMapping("/verify-zk")
    public Map<String, Boolean> verifyZk(@RequestBody ZkPresentation body, HttpServletRequest request) {
        SessionValues.requireUser(request);
        String nonce = SessionValues.consume(request, SessionValues.AGE_NONCE, String.class);
        Instant expiresAt = zkVerifier.verify(body.proof(), body.expiresAt(), nonce, issuer.zkPublicKey());
        // Revocation works through expiry here, so the pass never outlives the credential.
        Instant until = clock.instant().plus(ADULT_FOR);
        request.getSession().setAttribute(SessionValues.ADULT_UNTIL, until.isBefore(expiresAt) ? until : expiresAt);
        capture("zk", body.expiresAt() + "." + body.proof());
        return Map.of("adult", true);
    }

    /** Lab only: plays a shop that secretly keeps what it received, to try matching it with the issuer. */
    private void capture(String kind, String received) {
        if (labEnabled) {
            db.update("INSERT INTO captured_presentations(kind, received) VALUES (?, ?)", kind, received);
        }
    }
}
