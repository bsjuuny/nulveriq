package demo.nulveriq.custodian;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.HpkeKey;
import demo.nulveriq.common.Secrets;
import demo.nulveriq.common.SplitKey;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;

class ReleaseServiceTest {
    private static final String SHOP = "http://shop-a.localhost:5201";

    private static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-12-10T12:00:00Z");

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    @TempDir Path dir;
    private final MutableClock clock = new MutableClock();
    private final byte[] half = Secrets.randomBytes(32);
    private HpkeKey key;
    private ReleaseService service;

    @BeforeEach
    void setUp() {
        var source = new DriverManagerDataSource("jdbc:h2:mem:" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1");
        new ResourceDatabasePopulator(new ClassPathResource("schema.sql")).execute(source);
        key = HpkeKey.loadOrCreate(dir.resolve("key.txt"));
        service = new ReleaseService(key, new JdbcTemplate(source), clock, 8);
    }

    private String[] seal(String order) throws Exception {
        return HpkeKey.seal(key.publicKey(), SplitKey.CUSTODIAN_INFO, SplitKey.aad(SHOP, order), half);
    }

    private String ask(String order, String[] sealed) {
        return service.release(SHOP, order, sealed[0], sealed[1]);
    }

    private String refusal(String order, String[] sealed) {
        return assertThrows(ApiException.class, () -> ask(order, sealed)).code();
    }

    @Test
    void releasesAFewTimesPerOrder() throws Exception {
        String[] sealed = seal("order-1");
        for (int i = 0; i < ReleaseService.MAX_PER_ORDER; i++) {
            assertArrayEquals(half, Secrets.unb64(ask("order-1", sealed)));
        }
        assertEquals("release_limit", refusal("order-1", sealed));
    }

    @Test
    void limitsTheHourAcrossOrdersSoThatABulkReadStops() throws Exception {
        for (int i = 0; i < 8; i++) ask("order-" + i, seal("order-" + i));
        String[] next = seal("order-8");
        assertEquals("release_rate", refusal("order-8", next));
        clock.now = clock.now.plus(Duration.ofMinutes(61));
        ask("order-8", next);
    }

    @Test
    void parallelRequestsCannotBothPassTheCount() throws Exception {
        String[] sealed = seal("order-1");
        var start = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(32)) {
            var asked = IntStream.range(0, 32).mapToObj(i -> pool.submit(() -> {
                start.await();
                try {
                    ask("order-1", sealed);
                    return true;
                } catch (ApiException refused) {
                    return false;
                }
            })).toList();
            start.countDown();
            int granted = 0;
            for (var result : asked) granted += result.get() ? 1 : 0;
            assertEquals(ReleaseService.MAX_PER_ORDER, granted);
        }
    }

    @Test
    void aHalfCannotBeAskedForUnderAnotherOrder() throws Exception {
        assertEquals("cannot_open", refusal("order-2", seal("order-1")));
    }
}
