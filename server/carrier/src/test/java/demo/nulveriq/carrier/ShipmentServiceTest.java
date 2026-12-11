package demo.nulveriq.carrier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.HpkeKey;
import demo.nulveriq.common.Secrets;
import demo.nulveriq.common.SplitKey;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.UUID;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;

class ShipmentServiceTest {
    private static final String SHOP = "http://shop-a.localhost:5201";
    private static final String OTHER_SHOP = "http://shop-b.localhost:5202";
    private static final String ORDER = "order-reference-0001";

    private static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-12-10T12:00:00Z");

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    @TempDir Path dir;
    private final MutableClock clock = new MutableClock();
    private DeliveryCrypto crypto;
    private HpkeKey custodianKey;
    private String custodianRefuses;
    private Runnable duringRelease;
    private ShipmentService service;
    private JdbcTemplate db;

    @BeforeEach
    void setUp() {
        var source = new DriverManagerDataSource("jdbc:h2:mem:" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1");
        new ResourceDatabasePopulator(new ClassPathResource("schema.sql")).execute(source);
        db = new JdbcTemplate(source);
        custodianKey = HpkeKey.loadOrCreate(dir.resolve("custodian.txt"));
        crypto = DeliveryCrypto.loadOrCreate(dir.resolve("key.txt"), (shop, order, enc, sealed) -> {
            Runnable meanwhile = duringRelease;
            duringRelease = null;
            if (meanwhile != null) {
                meanwhile.run();
                throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, "release_rate");
            }
            if (custodianRefuses != null) throw new ApiException(HttpStatus.TOO_MANY_REQUESTS, custodianRefuses);
            try {
                return custodianKey.open(enc, sealed, SplitKey.CUSTODIAN_INFO, SplitKey.aad(shop, order));
            } catch (Exception e) {
                throw new ApiException(HttpStatus.UNPROCESSABLE_CONTENT, "cannot_decrypt");
            }
        });
        service = new ShipmentService(db, crypto, clock);
    }

    /** What the wallet does: encrypt, split the key, seal one half to each side. Returns {enc, envelope}. */
    private String[] seal(String shop, String order, String text) throws Exception {
        byte[] mine = Secrets.randomBytes(32);
        byte[] theirs = Secrets.randomBytes(32);
        byte[] whole = new byte[32];
        for (int i = 0; i < 32; i++) whole[i] = (byte) (mine[i] ^ theirs[i]);
        byte[] iv = Secrets.randomBytes(12);
        byte[] aad = SplitKey.aad(shop, order);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(whole, "AES"), new GCMParameterSpec(128, iv));
        cipher.updateAAD(aad);
        byte[] body = cipher.doFinal(text.getBytes(StandardCharsets.UTF_8));
        String[] carrier = HpkeKey.seal(crypto.publicKey(), SplitKey.CARRIER_INFO, aad, mine);
        String[] custodian = HpkeKey.seal(custodianKey.publicKey(), SplitKey.CUSTODIAN_INFO, aad, theirs);
        return new String[] {carrier[0], String.join(".", "v2", carrier[1], custodian[0], custodian[1],
                Secrets.b64(iv), Secrets.b64(body))};
    }

    private String register() throws Exception {
        String[] sealed = seal(SHOP, ORDER, "가상 주소");
        service.register(SHOP, ORDER, sealed[0], sealed[1]);
        return (String) service.list().get(0).get("id");
    }

    private String code(Runnable action) {
        return assertThrows(ApiException.class, action::run).code();
    }

    @Test
    void aRefusingCustodianShowsNothingAndCostsNoView() throws Exception {
        String id = register();
        custodianRefuses = "release_rate";
        assertEquals("release_rate", code(() -> service.reveal(id)));
        custodianRefuses = null;
        for (int i = 0; i < ShipmentService.MAX_VIEWS; i++) assertEquals("가상 주소", service.reveal(id));
    }

    @Test
    void aLateRefusalGivesNothingBackToTheReturnLeg() throws Exception {
        String id = register();
        duringRelease = () -> {
            service.delivered(id);
            service.requestReturn(SHOP, ORDER);
            service.reveal(id);
        };
        assertEquals("release_rate", code(() -> service.reveal(id)));
        service.reveal(id);
        service.reveal(id);
        assertEquals("access_closed", code(() -> service.reveal(id)));
    }

    @Test
    void theCarriersOwnHalfOpensNothing() throws Exception {
        String id = register();
        var alone = new ShipmentService(db, DeliveryCrypto.loadOrCreate(dir.resolve("key.txt"),
                (shop, order, enc, sealed) -> new byte[32]), clock);
        assertEquals("cannot_decrypt", code(() -> alone.reveal(id)));
    }

    @Test
    void opensAtMostThreeTimes() throws Exception {
        String id = register();
        for (int i = 0; i < ShipmentService.MAX_VIEWS; i++) assertEquals("가상 주소", service.reveal(id));
        assertEquals("access_closed", code(() -> service.reveal(id)));
    }

    @Test
    void ciphertextCannotBeMovedToAnotherShopOrOrder() throws Exception {
        String[] sealed = seal(SHOP, ORDER, "가상 주소");
        service.register(OTHER_SHOP, ORDER, sealed[0], sealed[1]);
        String id = (String) service.list().get(0).get("id");
        assertEquals("cannot_decrypt", code(() -> service.reveal(id)));
    }

    @Test
    void expiryClosesAccessAndDeletesCiphertext() throws Exception {
        String id = register();
        clock.now = clock.now.plus(ShipmentService.TRANSIT_WINDOW).plusSeconds(1);
        assertEquals("access_closed", code(() -> service.reveal(id)));
        service.purge();
        assertEquals(0, db.queryForObject("SELECT COUNT(*) FROM shipments WHERE ciphertext IS NOT NULL", Integer.class));
        assertEquals("shipment_state", code(() -> service.requestReturn(SHOP, ORDER)));
    }

    @Test
    void aLateDeliveryIsRecordedButTheExpiredAddressIsDropped() throws Exception {
        String id = register();
        clock.now = clock.now.plus(ShipmentService.TRANSIT_WINDOW).plusSeconds(1);
        service.delivered(id); // before any purge ran
        assertEquals("DELIVERED", service.status(SHOP, ORDER).orElseThrow());
        assertEquals(0, db.queryForObject("SELECT COUNT(*) FROM shipments WHERE ciphertext IS NOT NULL", Integer.class));
        assertEquals("shipment_state", code(() -> service.requestReturn(SHOP, ORDER)));
    }

    @Test
    void deliveryLocksAndExactlyOneReturnReopens() throws Exception {
        String id = register();
        assertEquals("shipment_state", code(() -> service.requestReturn(SHOP, ORDER)));
        service.delivered(id);
        service.delivered(id); // retry succeeds
        assertEquals("access_closed", code(() -> service.reveal(id)));
        clock.now = clock.now.plus(Duration.ofDays(10));
        service.requestReturn(SHOP, ORDER);
        assertEquals("가상 주소", service.reveal(id));
        service.requestReturn(SHOP, ORDER); // retry of an applied command: no new views, no new window
        assertEquals(1, db.queryForObject("SELECT views FROM shipments", Integer.class));
        assertEquals("shipment_state", code(() -> service.delivered(id))); // a stale click deletes nothing
        assertEquals("가상 주소", service.reveal(id));
        service.returned(id);
        service.returned(id); // retry succeeds
        assertEquals("RETURNED", service.status(SHOP, ORDER).orElseThrow());
        assertEquals("shipment_state", code(() -> service.requestReturn(SHOP, ORDER)));
        assertEquals("shipment_state", code(() -> service.delivered(id)));
        assertEquals(0, db.queryForObject("SELECT COUNT(*) FROM shipments WHERE ciphertext IS NOT NULL", Integer.class));
    }

    @Test
    void onlyTheOwningShopCanCancelAndCancelDeletes() throws Exception {
        String id = register();
        assertEquals("shipment_state", code(() -> service.cancel(OTHER_SHOP, ORDER)));
        service.cancel(SHOP, ORDER);
        service.cancel(SHOP, ORDER); // retry succeeds
        assertEquals("access_closed", code(() -> service.reveal(id)));
        assertEquals(0, db.queryForObject("SELECT COUNT(*) FROM shipments WHERE ciphertext IS NOT NULL", Integer.class));
    }

    @Test
    void aDeliveredParcelCannotBeCancelled() throws Exception {
        String id = register();
        service.delivered(id);
        assertEquals("shipment_state", code(() -> service.cancel(SHOP, ORDER)));
        assertEquals("DELIVERED", service.status(SHOP, ORDER).orElseThrow());
    }

    @Test
    void anOrderIsRegisteredOnceButAnIdenticalRetrySucceeds() throws Exception {
        String[] first = seal(SHOP, ORDER, "가상 주소");
        service.register(SHOP, ORDER, first[0], first[1]);
        service.register(SHOP, ORDER, first[0], first[1]);
        assertEquals(1, service.list().size());
        String[] other = seal(SHOP, ORDER, "다른 주소");
        assertEquals("already_registered", code(() -> service.register(SHOP, ORDER, other[0], other[1])));
    }
}
