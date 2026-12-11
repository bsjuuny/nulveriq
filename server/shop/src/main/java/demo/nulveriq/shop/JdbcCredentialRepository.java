package demo.nulveriq.shop;

import com.yubico.webauthn.CredentialRepository;
import com.yubico.webauthn.RegisteredCredential;
import com.yubico.webauthn.data.ByteArray;
import com.yubico.webauthn.data.PublicKeyCredentialDescriptor;
import demo.nulveriq.common.Secrets;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/** The WebAuthn "username" is the random user handle itself; there is no login name. */
@Repository
public class JdbcCredentialRepository implements CredentialRepository {
    private final JdbcTemplate db;

    public JdbcCredentialRepository(JdbcTemplate db) {
        this.db = db;
    }

    @Override
    public Set<PublicKeyCredentialDescriptor> getCredentialIdsForUsername(String username) {
        return db.queryForList("SELECT credential_id FROM credentials WHERE user_handle = ?", String.class, username)
                .stream().map(id -> PublicKeyCredentialDescriptor.builder().id(bytes(id)).build())
                .collect(Collectors.toSet());
    }

    @Override
    public Optional<ByteArray> getUserHandleForUsername(String username) {
        return exists(username) ? Optional.of(bytes(username)) : Optional.empty();
    }

    @Override
    public Optional<String> getUsernameForUserHandle(ByteArray userHandle) {
        String username = Secrets.b64(userHandle.getBytes());
        return exists(username) ? Optional.of(username) : Optional.empty();
    }

    @Override
    public Optional<RegisteredCredential> lookup(ByteArray credentialId, ByteArray userHandle) {
        return lookupAll(credentialId).stream().filter(c -> c.getUserHandle().equals(userHandle)).findFirst();
    }

    @Override
    public Set<RegisteredCredential> lookupAll(ByteArray credentialId) {
        List<RegisteredCredential> found = db.query(
                "SELECT credential_id, user_handle, public_key_cose, sign_count FROM credentials WHERE credential_id = ?",
                (rs, n) -> RegisteredCredential.builder()
                        .credentialId(bytes(rs.getString("credential_id")))
                        .userHandle(bytes(rs.getString("user_handle")))
                        .publicKeyCose(bytes(rs.getString("public_key_cose")))
                        .signatureCount(rs.getLong("sign_count"))
                        .build(),
                Secrets.b64(credentialId.getBytes()));
        return Set.copyOf(found);
    }

    private boolean exists(String userHandle) {
        return db.queryForObject("SELECT COUNT(*) FROM accounts WHERE user_handle = ?", Integer.class, userHandle) > 0;
    }

    private static ByteArray bytes(String base64Url) {
        return new ByteArray(Secrets.unb64(base64Url));
    }
}
