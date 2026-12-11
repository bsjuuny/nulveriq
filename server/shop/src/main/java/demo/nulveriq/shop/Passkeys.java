package demo.nulveriq.shop;

import com.yubico.webauthn.FinishRegistrationOptions;
import com.yubico.webauthn.RegistrationResult;
import com.yubico.webauthn.RelyingParty;
import com.yubico.webauthn.StartRegistrationOptions;
import com.yubico.webauthn.data.AuthenticatorSelectionCriteria;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredential;
import com.yubico.webauthn.data.PublicKeyCredentialCreationOptions;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import com.yubico.webauthn.data.RelyingPartyIdentity;
import com.yubico.webauthn.data.ResidentKeyRequirement;
import com.yubico.webauthn.data.UserIdentity;
import com.yubico.webauthn.data.UserVerificationRequirement;
import demo.nulveriq.common.ApiException;
import demo.nulveriq.common.Secrets;
import java.util.HashSet;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/** Creating a passkey is the same ceremony for sign-up, for adding a device and for recovery. */
@Component
public class Passkeys {
    private final RelyingParty relyingParty;
    private final JdbcCredentialRepository repository;
    private final JdbcTemplate db;

    public Passkeys(JdbcCredentialRepository repository, JdbcTemplate db, @Value("${nq.rp-id}") String rpId,
            @Value("${nq.public-origin}") String origin, @Value("${nq.shop-id}") String shopId) {
        this.relyingParty = RelyingParty.builder()
                .identity(RelyingPartyIdentity.builder().id(rpId).name(shopId).build())
                .credentialRepository(repository)
                .origins(Set.of(origin))
                .build();
        this.repository = repository;
        this.db = db;
    }

    RelyingParty relyingParty() {
        return relyingParty;
    }

    /** Options for another passkey on an existing account. */
    PublicKeyCredentialCreationOptions start(String user) {
        String nickname = db.queryForObject("SELECT nickname FROM accounts WHERE user_handle = ?", String.class, user);
        return start(new ByteArray(Secrets.unb64(user)), nickname);
    }

    PublicKeyCredentialCreationOptions start(ByteArray userHandle, String nickname) {
        var options = relyingParty.startRegistration(StartRegistrationOptions.builder()
                .user(UserIdentity.builder().name(nickname).displayName(nickname).id(userHandle).build())
                .authenticatorSelection(AuthenticatorSelectionCriteria.builder()
                        .residentKey(ResidentKeyRequirement.REQUIRED)
                        .userVerification(UserVerificationRequirement.REQUIRED)
                        .build())
                .build());
        // The library looks the exclude list up by the display name; here accounts are keyed by user handle.
        // Without it a device silently overwrites its existing passkey for this account.
        // A passkey that is still waiting for activation must not be overwritten either.
        String user = Secrets.b64(userHandle.getBytes());
        var exclude = new HashSet<>(repository.getCredentialIdsForUsername(user));
        for (String waiting : db.queryForList("SELECT credential_id FROM pending_recoveries WHERE user_handle = ?",
                String.class, user)) {
            exclude.add(PublicKeyCredentialDescriptor.builder().id(new ByteArray(Secrets.unb64(waiting))).build());
        }
        return options.toBuilder().excludeCredentials(exclude).build();
    }

    RegistrationResult finish(PublicKeyCredentialCreationOptions options, String credential) {
        RegistrationResult result;
        try {
            result = relyingParty.finishRegistration(FinishRegistrationOptions.builder()
                    .request(options)
                    .response(PublicKeyCredential.parseRegistrationResponseJson(credential))
                    .build());
        } catch (Exception e) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "registration_rejected");
        }
        if (!result.isUserVerified()) throw new ApiException(HttpStatus.UNAUTHORIZED, "registration_rejected");
        return result;
    }

    void save(String user, RegistrationResult result) {
        db.update("INSERT INTO credentials(credential_id, user_handle, public_key_cose, sign_count) VALUES (?, ?, ?, ?)",
                Secrets.b64(result.getKeyId().getId().getBytes()), user,
                Secrets.b64(result.getPublicKeyCose().getBytes()), result.getSignatureCount());
    }
}
