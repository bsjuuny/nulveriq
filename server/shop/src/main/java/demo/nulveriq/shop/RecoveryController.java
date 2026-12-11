package demo.nulveriq.shop;

import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import demo.nulveriq.common.Secrets;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.time.Clock;
import java.util.HashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/recovery")
public class RecoveryController {
    private static final String TELECOM = "http://telecom.localhost";
    private static final String BANK = "http://bank.localhost";

    private record NewPasskey(PublicKeyCredentialCreationOptions options, String user) {}

    public record Proofs(String telecom, String bank) {}

    private record Subjects(String telecom, String bank) {}

    private final RecoveryService recovery;
    private final ProviderClient providers;
    private final Passkeys passkeys;
    private final RecoveryProofVerifier verifier;
    private final Clock clock;

    public RecoveryController(RecoveryService recovery, ProviderClient providers, Passkeys passkeys, Clock clock,
            @Value("${nq.public-origin}") String origin) {
        this.recovery = recovery;
        this.providers = providers;
        this.passkeys = passkeys;
        this.clock = clock;
        this.verifier = new RecoveryProofVerifier(origin, clock);
    }

    /** What a signed-in device sees, including the warning that someone asked to take the account over. */
    @GetMapping
    public Map<String, Object> status(HttpServletRequest request) {
        String user = SessionValues.requireUser(request);
        Map<String, Object> status = new HashMap<>();
        recovery.pendingActivation(user).ifPresent(at -> status.put("activatesAt", at.toString()));
        status.put("linked", recovery.isLinked(user));
        return status;
    }

    @PostMapping("/cancel")
    public void cancel(HttpServletRequest request) {
        String user = SessionValues.requireUser(request);
        recovery.whileHolding(user, SessionValues.credential(request), () -> recovery.cancel(user));
    }

    @PostMapping("/enroll/nonce")
    public Map<String, String> enrollNonce(HttpServletRequest request) {
        SessionValues.requireRecentLogin(request, clock);
        return nonce(request.getSession(), SessionValues.ENROLL_NONCE);
    }

    /** Linking factors changes who can take the account over, so it needs a fresh passkey login. */
    @PostMapping("/enroll")
    public void enroll(@RequestBody Proofs body, HttpServletRequest request) {
        String user = SessionValues.requireRecentLogin(request, clock);
        Subjects subjects = verify(body, SessionValues.consume(request, SessionValues.ENROLL_NONCE, String.class));
        recovery.whileHolding(user, SessionValues.credential(request),
                () -> recovery.link(user, subjects.telecom(), subjects.bank()));
    }

    @PostMapping("/nonce")
    public Map<String, String> recoverNonce(HttpServletRequest request) {
        return nonce(request.getSession(true), SessionValues.RECOVERY_NONCE);
    }

    @PostMapping(value = "/options", produces = MediaType.APPLICATION_JSON_VALUE)
    public String options(@RequestBody Proofs body, HttpServletRequest request) throws Exception {
        Subjects subjects = verify(body, SessionValues.consume(request, SessionValues.RECOVERY_NONCE, String.class));
        // Refused here, before the device creates anything it could overwrite another passkey with.
        String user = recovery.reserve(subjects.telecom(), subjects.bank(), request.getSession().getId());
        var options = passkeys.start(user);
        request.getSession().setAttribute(SessionValues.RECOVERY, new NewPasskey(options, user));
        return options.toCredentialsCreateJson();
    }

    @PostMapping("/abort")
    public void abort(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) recovery.release(session.getId());
    }

    /** Stores the new passkey as waiting. Deliberately does not sign anyone in. */
    @PostMapping("/finish")
    public Map<String, String> finish(@RequestBody AuthController.CredentialResponse body, HttpServletRequest request) {
        NewPasskey pending = SessionValues.consume(request, SessionValues.RECOVERY, NewPasskey.class);
        RegistrationResult result = passkeys.finish(pending.options(), body.credential());
        var activatesAt = recovery.request(pending.user(), request.getSession().getId(),
                Secrets.b64(result.getKeyId().getId().getBytes()),
                Secrets.b64(result.getPublicKeyCose().getBytes()), result.getSignatureCount());
        return Map.of("activatesAt", activatesAt.toString());
    }

    private Subjects verify(Proofs body, String nonce) {
        return new Subjects(
                verifier.verify(body.telecom(), TELECOM, providers.telecomKey(), nonce),
                verifier.verify(body.bank(), BANK, providers.bankKey(), nonce));
    }

    /** Both providers sign the same nonce, so it is kept until the pair is submitted once. */
    private static Map<String, String> nonce(HttpSession session, String name) {
        synchronized (session) {
            if (!(session.getAttribute(name) instanceof String)) session.setAttribute(name, Secrets.randomToken());
            return Map.of("nonce", (String) session.getAttribute(name));
        }
    }
}
