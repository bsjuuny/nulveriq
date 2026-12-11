package demo.nulveriq.issuer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import demo.nulveriq.common.ApiException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;

class ZkCredentialServiceTest {
    @TempDir Path dir;
    private JdbcTemplate db;
    private Runnable whileSigning = () -> {};
    private ZkCredentialService zk;

    @BeforeEach
    void setUp() {
        var source = new DriverManagerDataSource("jdbc:h2:mem:" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1");
        new ResourceDatabasePopulator(new ClassPathResource("schema.sql")).execute(source);
        db = new JdbcTemplate(source);
        var signer = new ZkSigner("http://127.0.0.1:1", "unused") {
            @Override
            public Map<?, ?> sign(List<String> messages) {
                whileSigning.run();
                return Map.of("signature", "s", "publicKey", "k");
            }
        };
        zk = new ZkCredentialService(signer, "http://issuer.localhost", 60, false, db);
    }

    @Test
    void aRevocationThatArrivesDuringSigningStillWins() {
        assertEquals("s", zk.issue("adult").signature());
        var credentials = new CredentialService(dir.toString(), "http://issuer.localhost", db);
        whileSigning = () -> credentials.revoke("adult");
        assertEquals("revoked", assertThrows(ApiException.class, () -> zk.issue("adult")).code());
    }

    @Test
    void everyoneInOneSlotGetsTheSameExpiry() {
        assertEquals(180, ZkCredentialService.expiry(60, 60));
        assertEquals(180, ZkCredentialService.expiry(119, 60));
        assertEquals(240, ZkCredentialService.expiry(120, 60));
    }
}
