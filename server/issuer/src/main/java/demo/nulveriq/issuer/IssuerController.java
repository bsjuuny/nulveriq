package demo.nulveriq.issuer;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class IssuerController {
    private final CredentialService credentials;
    private final ZkCredentialService zk;
    private final JdbcTemplate db;
    private final String operatorToken;
    private final boolean labEnabled;

    public IssuerController(CredentialService credentials, ZkCredentialService zk, JdbcTemplate db,
            @Value("${nq.operator-token}") String operatorToken, @Value("${nq.lab-enabled}") boolean labEnabled) {
        this.credentials = credentials;
        this.zk = zk;
        this.db = db;
        this.operatorToken = operatorToken;
        this.labEnabled = labEnabled;
    }

    public record IssueRequest(String personaId, List<Map<String, Object>> holderKeys) {}
    public record RevokeRequest(String personaId) {}
    public record ZkRequest(String personaId) {}

    @PostMapping("/zk/issue")
    public ZkCredentialService.Issued issueZk(@RequestBody ZkRequest request) {
        return zk.issue(request.personaId());
    }

    @GetMapping("/zk/public-key")
    public Map<?, ?> zkPublicKey() {
        return zk.publicKey();
    }

    /** INTENTIONALLY DANGEROUS: the issuer's own records, to show what colluding with a shop would reveal. */
    @GetMapping("/lab/records")
    public Map<String, List<Map<String, Object>>> records(
            @RequestHeader(value = "X-Operator-Token", required = false) String token) {
        if (!labEnabled) throw new ApiException(HttpStatus.NOT_FOUND, "not_found");
        requireOperator(token);
        return Map.of("sdJwt", db.queryForList("SELECT status_index, persona_id FROM credentials"),
                "zk", db.queryForList("SELECT persona_id, expires_at, signature FROM zk_issuances"));
    }

    @GetMapping("/jwk")
    public Map<String, Object> jwk() {
        return credentials.publicJwk();
    }

    @GetMapping("/personas")
    public List<Map<String, String>> personas() {
        return Persona.ALL.stream().map(p -> Map.of("id", p.id(), "label", p.label())).toList();
    }

    @PostMapping("/issue")
    public Map<String, Object> issue(@RequestBody IssueRequest request) {
        return Map.of("credentials", credentials.issue(request.personaId(), request.holderKeys()));
    }

    @GetMapping("/status-list")
    public Map<String, String> statusList() {
        return Map.of("token", credentials.statusList());
    }

    @PostMapping("/revoke")
    public Map<String, Integer> revoke(@RequestHeader(value = "X-Operator-Token", required = false) String token,
            @RequestBody RevokeRequest request) {
        requireOperator(token);
        return Map.of("revoked", credentials.revoke(request.personaId()));
    }

    private void requireOperator(String token) {
        if (!Secrets.matches(operatorToken, token)) throw new ApiException(HttpStatus.UNAUTHORIZED, "operator_required");
    }
}
