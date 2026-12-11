package demo.nulveriq.shop;

import demo.nulveriq.common.ApiException;
import java.util.List;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/**
 * INTENTIONALLY VULNERABLE. Reproduces "knows the phone number and birth date, therefore is the owner"
 * so the demo can show it next to passkeys. Only exists when the lab is enabled.
 */
@RestController
@ConditionalOnProperty(name = "nq.lab-enabled", havingValue = "true")
public class LegacyController {
    public record Recovery(String phone, String birthDate) {}

    private final JdbcTemplate db;

    /** The fictional comparison record exists only when the lab is on. */
    public LegacyController(JdbcTemplate db) {
        this.db = db;
        db.update("MERGE INTO legacy_users(phone, name, birth_date, address) KEY(phone) VALUES (?, ?, ?, ?)",
                "010-0000-1234", "김가상", "1990-03-14", "가상시 예시구 샘플로 1, LEGACY-ADDR-001");
    }

    @PostMapping("/api/legacy/recover")
    public Map<String, Object> recover(@RequestBody Recovery body) {
        List<Map<String, Object>> found = db.queryForList(
                "SELECT name, phone, address FROM legacy_users WHERE phone = ? AND birth_date = ?",
                body.phone(), body.birthDate());
        if (found.isEmpty()) throw new ApiException(HttpStatus.UNAUTHORIZED, "not_found");
        Map<String, Object> row = found.get(0); // column lookup ignores case, JSON field names would not
        return Map.of("name", row.get("name"), "phone", row.get("phone"), "address", row.get("address"));
    }
}
