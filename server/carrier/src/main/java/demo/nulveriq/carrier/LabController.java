package demo.nulveriq.carrier;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

/**
 * INTENTIONALLY DANGEROUS: hands out everything the carrier has, to simulate a complete breach of it.
 * Off unless the lab is enabled.
 */
@RestController
@ConditionalOnProperty(name = "nq.lab-enabled", havingValue = "true")
public class LabController {
    private final JdbcTemplate db;
    private final DeliveryCrypto crypto;
    private final String operatorToken;
    private final String custodianKey;

    public LabController(JdbcTemplate db, DeliveryCrypto crypto, @Value("${nq.operator-token}") String operatorToken,
            @Value("${nq.custodian-key}") String custodianKey) {
        this.db = db;
        this.crypto = crypto;
        this.operatorToken = operatorToken;
        this.custodianKey = custodianKey;
    }

    @GetMapping("/api/lab/steal")
    public Map<String, Object> steal(@RequestHeader(value = "X-Operator-Token", required = false) String token) {
        if (!Secrets.matches(operatorToken, token)) throw new ApiException(HttpStatus.UNAUTHORIZED, "operator_required");
        return Map.of("privateKey", crypto.privateKeyForLab(), "custodianKey", custodianKey,
                "shipments", db.queryForList("SELECT shop_origin, order_ref, enc, ciphertext FROM shipments "
                        + "WHERE ciphertext IS NOT NULL ORDER BY expires_at DESC"));
    }
}
