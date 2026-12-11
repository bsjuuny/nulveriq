package demo.nulveriq.common;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.hpke.HPKE;

/** One HPKE (RFC 9180) receiving key: base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM. */
public final class HpkeKey {
    private final HPKE hpke = suite();
    private final AsymmetricCipherKeyPair pair;

    private HpkeKey(byte[] privateKey, byte[] publicKey) {
        this.pair = hpke.deserializePrivateKey(privateKey, publicKey);
    }

    private static HPKE suite() {
        return new HPKE(HPKE.mode_base, HPKE.kem_P256_SHA256, HPKE.kdf_HKDF_SHA256, HPKE.aead_AES_GCM128);
    }

    /** Development-only key storage: a plain file in the service's own data directory. */
    public static HpkeKey loadOrCreate(Path file) {
        try {
            if (!Files.exists(file)) {
                HPKE hpke = suite();
                AsymmetricCipherKeyPair created = hpke.generatePrivateKey();
                Files.createDirectories(file.getParent());
                Files.write(file, List.of(
                        Secrets.b64(hpke.serializePrivateKey(created.getPrivate())),
                        Secrets.b64(hpke.serializePublicKey(created.getPublic()))));
            }
            List<String> lines = Files.readAllLines(file);
            return new HpkeKey(Secrets.unb64(lines.get(0)), Secrets.unb64(lines.get(1)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public String publicKey() {
        return Secrets.b64(hpke.serializePublicKey(pair.getPublic()));
    }

    /** For the lab only, which plays a thief who has the key file. */
    public String privateKey() {
        return Secrets.b64(hpke.serializePrivateKey(pair.getPrivate()));
    }

    public byte[] open(String enc, String sealed, byte[] info, byte[] aad) throws Exception {
        return hpke.open(Secrets.unb64(enc), pair, info, aad, Secrets.unb64(sealed), null, null, null);
    }

    /** Sender side, used by tests; in the demo the wallet does this in the browser. Returns {enc, sealed}. */
    public static String[] seal(String publicKey, byte[] info, byte[] aad, byte[] plain) throws Exception {
        HPKE hpke = suite();
        var sender = hpke.setupBaseS(hpke.deserializePublicKey(Secrets.unb64(publicKey)), info);
        byte[] sealed = sender.seal(aad, plain);
        return new String[] {Secrets.b64(sender.getEncapsulation()), Secrets.b64(sealed)};
    }
}
