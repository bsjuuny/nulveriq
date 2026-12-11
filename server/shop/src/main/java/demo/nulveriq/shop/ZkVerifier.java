package demo.nulveriq.shop;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.ZkAge;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;
import java.util.function.Predicate;
import org.springframework.http.HttpStatus;

/**
 * Decides what a zero-knowledge age proof must show; the BBS arithmetic is done by this shop's own sidecar.
 * The holder supplies only the proof and the expiry. Everything else is fixed here, and a wrong expiry
 * makes the proof fail because the issuer signed the real one.
 */
public class ZkVerifier {
    private static final int MAX_PROOF_CHARS = 2000;

    private final String issuerId;
    private final String audience;
    private final Clock clock;
    /** Sends one request to the sidecar and answers whether the proof is valid. */
    private final Predicate<Map<String, Object>> sidecar;

    public ZkVerifier(String issuerId, String audience, Clock clock, Predicate<Map<String, Object>> sidecar) {
        this.issuerId = issuerId;
        this.audience = audience;
        this.clock = clock;
        this.sidecar = sidecar;
    }

    /** Returns the credential's expiry; throws unless every check passes. */
    public Instant verify(String proof, Long expiresAt, String expectedNonce, String issuerPublicKey) {
        if (proof == null || proof.length() > MAX_PROOF_CHARS || expiresAt == null || expectedNonce == null) {
            throw rejected("zk_rejected");
        }
        if (expiresAt <= clock.instant().getEpochSecond()) throw rejected("zk_expired");
        boolean valid = sidecar.test(Map.of(
                "publicKey", issuerPublicKey,
                "proof", proof,
                "messages", ZkAge.required(issuerId, expiresAt),
                "indexes", ZkAge.DISCLOSED,
                "presentationHeader", ZkAge.presentationHeader(audience, expectedNonce)));
        if (!valid) throw rejected("zk_rejected");
        return Instant.ofEpochSecond(expiresAt);
    }

    private static ApiException rejected(String code) {
        return new ApiException(HttpStatus.UNAUTHORIZED, code);
    }
}
