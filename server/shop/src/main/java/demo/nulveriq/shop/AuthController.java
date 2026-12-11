package demo.nulveriq.shop;

import com.yubico.webauthn.AssertionRequest;
import com.yubico.webauthn.AssertionResult;
import com.yubico.webauthn.FinishAssertionOptions;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.StartAssertionOptions;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.UserVerificationRequirement;
import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.sql.Timestamp;
import java.time.Clock;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class AuthController {
    private record Pending(PublicKeyCredentialCreationOptions options, String nickname) {}

    public record NicknameRequest(String nickname) {}
    /** The browser's response, passed through as a JSON string so the WebAuthn library parses it itself. */
    public record CredentialResponse(String credential) {}

    private final Passkeys passkeys;
    private final RecoveryService recovery;
    private final JdbcTemplate db;
    private final TransactionTemplate tx;
    private final Clock clock;

    public AuthController(Passkeys passkeys, RecoveryService recovery, JdbcTemplate db, TransactionTemplate tx,
            Clock clock) {
        this.passkeys = passkeys;
        this.recovery = recovery;
        this.db = db;
        this.tx = tx;
        this.clock = clock;
    }

    @PostMapping(value = "/register/options", produces = MediaType.APPLICATION_JSON_VALUE)
    public String registerOptions(@RequestBody NicknameRequest body, HttpServletRequest request) throws Exception {
        String nickname = body.nickname() == null ? "" : body.nickname().strip();
        if (nickname.isEmpty() || nickname.length() > 40) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "invalid_nickname");
        }
        var options = passkeys.start(new ByteArray(Secrets.randomBytes(32)), nickname);
        request.getSession(true).setAttribute(SessionValues.REGISTRATION, new Pending(options, nickname));
        return options.toCredentialsCreateJson();
    }

    @PostMapping("/register/verify")
    public Map<String, String> registerVerify(@RequestBody CredentialResponse body, HttpServletRequest request) {
        Pending pending = SessionValues.consume(request, SessionValues.REGISTRATION, Pending.class);
        RegistrationResult result = passkeys.finish(pending.options(), body.credential());
        String handle = Secrets.b64(pending.options().getUser().getId().getBytes());
        tx.executeWithoutResult(status -> {
            db.update("INSERT INTO accounts(user_handle, nickname, created_at) VALUES (?, ?, ?)",
                    handle, pending.nickname(), Timestamp.from(clock.instant()));
            passkeys.save(handle, result);
        });
        SessionValues.signIn(request, handle, Secrets.b64(result.getKeyId().getId().getBytes()), clock);
        return Map.of("nickname", pending.nickname());
    }

    @PostMapping(value = "/login/options", produces = MediaType.APPLICATION_JSON_VALUE)
    public String loginOptions(HttpServletRequest request) throws Exception {
        AssertionRequest assertion = passkeys.relyingParty().startAssertion(StartAssertionOptions.builder()
                .userVerification(UserVerificationRequirement.REQUIRED)
                .build());
        request.getSession(true).setAttribute(SessionValues.ASSERTION, assertion);
        return assertion.toCredentialsGetJson();
    }

    @PostMapping("/login/verify")
    public Map<String, String> loginVerify(@RequestBody CredentialResponse body, HttpServletRequest request) {
        AssertionRequest assertion = SessionValues.consume(request, SessionValues.ASSERTION, AssertionRequest.class);
        recovery.activateDue(); // a recovery whose wait is over takes effect before anyone signs in
        AssertionResult result;
        try {
            result = passkeys.relyingParty().finishAssertion(FinishAssertionOptions.builder()
                    .request(assertion)
                    .response(PublicKeyCredential.parseAssertionResponseJson(body.credential()))
                    .build());
        } catch (Exception e) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "login_rejected");
        }
        if (!result.isSuccess() || !result.isUserVerified()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "login_rejected");
        }
        db.update("UPDATE credentials SET sign_count = ? WHERE credential_id = ?",
                result.getSignatureCount(), Secrets.b64(result.getCredential().getCredentialId().getBytes()));
        SessionValues.signIn(request, result.getUsername(),
                Secrets.b64(result.getCredential().getCredentialId().getBytes()), clock);
        return Map.of("nickname", nickname(result.getUsername()));
    }

    @GetMapping("/me")
    public Map<String, String> me(HttpServletRequest request) {
        return Map.of("nickname", nickname(SessionValues.requireUser(request)));
    }

    @PostMapping("/logout")
    public void logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) session.invalidate();
    }

    private String nickname(String handle) {
        return db.queryForObject("SELECT nickname FROM accounts WHERE user_handle = ?", String.class, handle);
    }
}
