package demo.nulveriq.shop;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** INTENTIONALLY DANGEROUS: hands out the whole database to simulate a breach. Off unless the lab is enabled. */
@RestController
@ConditionalOnProperty(name = "nq.lab-enabled", havingValue = "true")
public class LabController {
    private final JdbcTemplate db;

    public LabController(JdbcTemplate db) {
        this.db = db;
    }

    @GetMapping("/api/lab/dump")
    public Map<String, List<Map<String, Object>>> dump() {
        Map<String, List<Map<String, Object>>> tables = new LinkedHashMap<>();
        for (String table : List.of("accounts", "credentials", "orders", "recovery_links", "pending_recoveries", "legacy_users",
                "captured_presentations")) {
            tables.put(table, db.queryForList("SELECT * FROM " + table));
        }
        return tables;
    }
}
