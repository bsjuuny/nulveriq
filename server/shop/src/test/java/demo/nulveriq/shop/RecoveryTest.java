package demo.nulveriq.shop;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import demo.nulveriq.common.ApiException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

class RecoveryTest {
    private static final Duration DELAY = Duration.ofDays(1);
    private static final String SHOP = "http://shop-a.localhost:5201";
    private static final String ISSUER = "http://telecom.localhost";

    private static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-12-10T12:00:00Z");

        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { return now; }
    }

    private final MutableClock clock = new MutableClock();
    private JdbcTemplate db;
    private RecoveryService recovery;

    @BeforeEach
    void setUp() {
        var source = new DriverManagerDataSource("jdbc:h2:mem:" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1");
        new ResourceDatabasePopulator(new ClassPathResource("schema.sql")).execute(source);
        db = new JdbcTemplate(source);
        recovery = new RecoveryService(db, new TransactionTemplate(new DataSourceTransactionManager(source)), clock, DELAY);
        db.update("INSERT INTO accounts(user_handle, nickname, created_at) VALUES ('u1', 'n', CURRENT_TIMESTAMP)");
        db.update("INSERT INTO credentials VALUES ('old', 'u1', 'key', 0)");
        recovery.link("u1", "tel-1", "bank-1");
    }

    private List<String> credentials() {
        return db.queryForList("SELECT credential_id FROM credentials WHERE user_handle = 'u1'", String.class);
    }

    private void file(String credentialId, String key, long signCount) {
        recovery.reserve("tel-1", "bank-1", "session-1");
        recovery.request("u1", "session-1", credentialId, key, signCount);
    }

    private String code(Runnable action) {
        return assertThrows(ApiException.class, action::run).code();
    }

    @Test
    void bothFactorsMustMatchTheSameAccount() {
        assertEquals(List.of("u1"), recovery.accountsFor("tel-1", "bank-1"));
        assertTrue(recovery.accountsFor("tel-1", "bank-new").isEmpty());
        assertTrue(recovery.accountsFor("tel-new", "bank-1").isEmpty());
    }

    @Test
    void aNewPasskeyWaitsThenReplacesTheOldOnes() {
        file("new", "key2", 0);
        clock.now = clock.now.plus(DELAY).minusSeconds(1);
        recovery.activateDue();
        assertEquals(List.of("old"), credentials());
        clock.now = clock.now.plusSeconds(1);
        recovery.activateDue();
        assertEquals(List.of("new"), credentials());
        assertEquals("nothing_to_cancel", code(() -> recovery.cancel("u1")));
    }

    @Test
    void cancellingKeepsTheOldPasskeyForever() {
        file("new", "key2", 0);
        recovery.cancel("u1");
        clock.now = clock.now.plus(DELAY.multipliedBy(2));
        recovery.activateDue();
        assertEquals(List.of("old"), credentials());
    }

    @Test
    void aWaitingRequestCannotBeReplaced() {
        file("new", "key2", 0);
        assertEquals("recovery_pending", code(() -> recovery.reserve("tel-1", "bank-1", "session-2")));
    }

    @Test
    void cancelTooLateDoesNotUndoAnActivation() {
        file("new", "key2", 0);
        clock.now = clock.now.plus(DELAY);
        assertEquals("nothing_to_cancel", code(() -> recovery.cancel("u1")));
        assertEquals(List.of("new"), credentials());
    }

    @Test
    void aCredentialIdTakenElsewhereDropsOnlyThatRequest() {
        file("new", "key2", 0);
        db.update("INSERT INTO accounts(user_handle, nickname, created_at) VALUES ('u2', 'm', CURRENT_TIMESTAMP)");
        db.update("INSERT INTO credentials VALUES ('new', 'u2', 'key', 0)");
        clock.now = clock.now.plus(DELAY);
        assertDoesNotThrow(() -> recovery.activateDue());
        assertEquals(List.of("old"), credentials());
        assertTrue(recovery.pendingActivation("u1").isEmpty());
    }

    @Test
    void aSessionEndsWhenItsPasskeyIsGone() throws Exception {
        var guard = new RevokedSessionGuard(recovery);
        var request = new MockHttpServletRequest();
        SessionValues.signIn(request, "u1", "old", clock);
        guard.preHandle(request, null, null);
        assertEquals("u1", SessionValues.requireUser(request));
        file("new", "key2", 0);
        clock.now = clock.now.plus(DELAY); // activation removes "old"
        guard.preHandle(request, null, null);
        assertEquals("login_required", code(() -> SessionValues.requireUser(request)));
    }

    private void secondAccount() {
        db.update("INSERT INTO accounts(user_handle, nickname, created_at) VALUES ('u2', 'm', CURRENT_TIMESTAMP)");
    }

    @Test
    void theSameCredentialIdUnderAnotherAccountDoesNotKeepASessionAlive() throws Exception {
        var request = new MockHttpServletRequest();
        SessionValues.signIn(request, "u1", "old", clock);
        db.update("DELETE FROM credentials WHERE credential_id = 'old'");
        secondAccount();
        db.update("INSERT INTO credentials VALUES ('old', 'u2', 'key', 0)"); // re-registered by someone else
        new RevokedSessionGuard(recovery).preHandle(request, null, null);
        assertEquals("login_required", code(() -> SessionValues.requireUser(request)));
    }

    @Test
    void aChangeIsRefusedIfThePasskeyWasReplacedMeanwhile() {
        file("new", "key2", 0);
        clock.now = clock.now.plus(DELAY);
        assertEquals("login_required", code(() -> recovery.whileHolding("u1", "old",
                () -> db.update("DELETE FROM credentials WHERE credential_id = 'new'"))));
        assertEquals(List.of("new"), credentials());
    }

    @Test
    void relinkingDropsAWaitingRequestAndAnyPermissionAlreadyGiven() {
        file("new", "key2", 0);
        recovery.link("u1", "tel-1", "bank-2");
        assertTrue(recovery.pendingActivation("u1").isEmpty());
        // Proofs of the old pair no longer lead to a permission.
        assertEquals("recovery_rejected", code(() -> recovery.reserve("tel-1", "bank-1", "session-1")));
        recovery.reserve("tel-1", "bank-2", "session-1");
        recovery.link("u1", "tel-1", "bank-2"); // saving the very same pair again
        assertEquals("recovery_rejected", code(() -> recovery.request("u1", "session-1", "late", "key3", 0)));
    }

    @Test
    void onlyOnePermissionToCreateARecoveryPasskeyIsOutAtATime() {
        assertEquals("u1", recovery.reserve("tel-1", "bank-1", "session-1"));
        for (String holder : List.of("session-1", "session-2")) {
            assertEquals("recovery_in_progress", code(() -> recovery.reserve("tel-1", "bank-1", holder)));
        }
        assertEquals("recovery_rejected", code(() -> recovery.request("u1", "session-2", "other", "key", 0)));
        recovery.release("session-2"); // only the holder can give it up
        assertEquals("recovery_in_progress", code(() -> recovery.reserve("tel-1", "bank-1", "session-2")));
        recovery.release("session-1");
        recovery.reserve("tel-1", "bank-1", "session-2");
        clock.now = clock.now.plus(Duration.ofMinutes(5));
        assertEquals("recovery_rejected", code(() -> recovery.request("u1", "session-2", "late", "key", 0)));
        recovery.reserve("tel-1", "bank-1", "session-3");
        recovery.request("u1", "session-3", "new", "key2", 0);
    }

    @Test
    void aSessionRevokedWhileItsBodyWasArrivingIsEndedAfterTheBodyIsRead() {
        var guard = new RevokedSessionGuard(recovery);
        var request = new MockHttpServletRequest();
        SessionValues.signIn(request, "u1", "old", clock);
        guard.preHandle(request, null, null);
        db.update("DELETE FROM credentials WHERE credential_id = 'old'");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        try {
            guard.afterBodyRead("body", null, null, null, null);
        } finally {
            RequestContextHolder.resetRequestAttributes();
        }
        assertEquals("login_required", code(() -> SessionValues.requireUser(request)));
    }

    @Test
    void onePairOfFactorsBelongsToOneAccount() {
        secondAccount();
        assertEquals("factors_in_use", code(() -> recovery.link("u2", "tel-1", "bank-1")));
        assertEquals(List.of("u1"), recovery.accountsFor("tel-1", "bank-1"));
        recovery.link("u1", "tel-1", "bank-1"); // saving the same pair again is fine
    }

    @Test
    void endpointsThatChangeAccessRejectAnOldLogin() {
        var request = new MockHttpServletRequest();
        SessionValues.signIn(request, "u1", "old", clock);
        clock.now = clock.now.plus(Duration.ofMinutes(5)).plusSeconds(1);
        var keys = new PasskeyController(null, db, recovery, clock);
        var factors = new RecoveryController(recovery, null, null, clock, SHOP);
        for (Executable call : List.<Executable>of(
                () -> keys.options(request),
                () -> keys.verify(new AuthController.CredentialResponse("x"), request),
                () -> keys.remove(new PasskeyController.Removal("old"), request),
                () -> factors.enrollNonce(request),
                () -> factors.enroll(new RecoveryController.Proofs("x", "y"), request))) {
            assertEquals("reauth_required", assertThrows(ApiException.class, call).code());
        }
    }

    @Test
    void controllersRefuseASessionWhosePasskeyIsGone() {
        var request = new MockHttpServletRequest();
        SessionValues.signIn(request, "u1", "old", clock);
        file("new", "key2", 0);
        db.update("INSERT INTO credentials VALUES ('spare', 'u1', 'key', 0)");
        db.update("DELETE FROM credentials WHERE credential_id = 'old'"); // revoked while the request was on its way
        var keys = new PasskeyController(null, db, recovery, clock);
        var factors = new RecoveryController(recovery, null, null, clock, SHOP);
        assertEquals("login_required", code(() -> keys.remove(new PasskeyController.Removal("spare"), request)));
        assertEquals("login_required", code(() -> factors.cancel(request)));
        assertEquals(List.of("spare"), credentials());
        assertTrue(recovery.pendingActivation("u1").isPresent());
    }

    @Test
    void providerStatementsAreBoundToIssuerShopNonceKeyAndTime() throws Exception {
        ECKey key = new ECKeyGenerator(Curve.P_256).generate();
        ECKey stranger = new ECKeyGenerator(Curve.P_256).generate();
        var verifier = new RecoveryProofVerifier(SHOP, clock);
        Date later = Date.from(clock.now.plusSeconds(60));

        String good = statement(key, ISSUER, SHOP, "n1", later, "nq-recovery+jwt");
        assertEquals("subject", verifier.verify(good, ISSUER, key.toPublicJWK(), "n1"));
        for (String bad : List.of(
                statement(stranger, ISSUER, SHOP, "n1", later, "nq-recovery+jwt"),
                statement(key, "http://bank.localhost", SHOP, "n1", later, "nq-recovery+jwt"),
                statement(key, ISSUER, "http://shop-b.localhost:5202", "n1", later, "nq-recovery+jwt"),
                statement(key, ISSUER, SHOP, "n0", later, "nq-recovery+jwt"),
                statement(key, ISSUER, SHOP, "n1", Date.from(clock.now.minusSeconds(1)), "nq-recovery+jwt"),
                statement(key, ISSUER, SHOP, "n1", later, "JWT"),
                "garbage")) {
            assertEquals("recovery_rejected", code(() -> verifier.verify(bad, ISSUER, key.toPublicJWK(), "n1")));
        }
        assertEquals("recovery_rejected", code(() -> verifier.verify(null, ISSUER, key.toPublicJWK(), "n1")));
    }

    @Test
    void changingAccessNeedsARecentPasskeyLogin() {
        var request = new MockHttpServletRequest();
        SessionValues.signIn(request, "u1", "old", clock);
        clock.now = clock.now.plus(Duration.ofMinutes(5));
        assertDoesNotThrow(() -> SessionValues.requireRecentLogin(request, clock));
        clock.now = clock.now.plusSeconds(1);
        assertEquals("reauth_required", code(() -> SessionValues.requireRecentLogin(request, clock)));
        assertDoesNotThrow(() -> SessionValues.requireUser(request));
    }

    private static String statement(ECKey signer, String issuer, String audience, String nonce, Date expires, String type)
            throws Exception {
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType(type)).build(),
                new JWTClaimsSet.Builder().issuer(issuer).audience(audience).subject("subject")
                        .claim("nonce", nonce).expirationTime(expires).build());
        jwt.sign(new ECDSASigner(signer));
        return jwt.serialize();
    }
}
