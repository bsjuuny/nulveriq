package demo.nulveriq.shop;

import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import demo.nulveriq.common.ApiException;
import jakarta.servlet.http.HttpServletRequest;
import java.time.Clock;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** The first line of recovery: register a second device while you still have the first. */
@RestController
@RequestMapping("/api/passkeys")
public class PasskeyController {
    public record Removal(String id) {}

    private final Passkeys passkeys;
    private final JdbcTemplate db;
    private final RecoveryService recovery;
    private final Clock clock;

    public PasskeyController(Passkeys passkeys, JdbcTemplate db, RecoveryService recovery, Clock clock) {
        this.recovery = recovery;
        this.passkeys = passkeys;
        this.db = db;
        this.clock = clock;
    }

    @GetMapping
    public List<String> list(HttpServletRequest request) {
        return db.queryForList("SELECT credential_id FROM credentials WHERE user_handle = ? ORDER BY credential_id",
                String.class, SessionValues.requireUser(request));
    }

    @PostMapping(value = "/options", produces = MediaType.APPLICATION_JSON_VALUE)
    public String options(HttpServletRequest request) throws Exception {
        var options = passkeys.start(SessionValues.requireRecentLogin(request, clock));
        request.getSession().setAttribute(SessionValues.ADDITION, options);
        return options.toCredentialsCreateJson();
    }

    @PostMapping("/verify")
    public void verify(@RequestBody AuthController.CredentialResponse body, HttpServletRequest request) {
        String user = SessionValues.requireRecentLogin(request, clock);
        var options = SessionValues.consume(request, SessionValues.ADDITION, PublicKeyCredentialCreationOptions.class);
        var result = passkeys.finish(options, body.credential());
        recovery.whileHolding(user, SessionValues.credential(request), () -> passkeys.save(user, result));
    }

    /** The last passkey cannot be removed, or the account would have no way in. */
    @PostMapping("/remove")
    public void remove(@RequestBody Removal body, HttpServletRequest request) {
        String user = SessionValues.requireRecentLogin(request, clock);
        recovery.whileHolding(user, SessionValues.credential(request), () -> {
            if (db.queryForObject("SELECT COUNT(*) FROM credentials WHERE user_handle = ?", Integer.class, user) < 2) {
                throw new ApiException(HttpStatus.CONFLICT, "last_passkey");
            }
            db.update("DELETE FROM credentials WHERE user_handle = ? AND credential_id = ?", user, body.id());
        });
    }
}
