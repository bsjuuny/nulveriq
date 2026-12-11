package demo.nulveriq.carrier;

import demo.nulveriq.common.HpkeKey;
import demo.nulveriq.common.Secrets;
import demo.nulveriq.common.SplitKey;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Opens an address with two key halves: the carrier's own, and the custodian's, which has to be asked for.
 * The envelope is "v2.carrierHalf.custodianEnc.custodianHalf.iv.body"; the carrier's HPKE encapsulation is
 * stored beside it. A stolen carrier database and key file therefore open nothing by themselves.
 */
public class DeliveryCrypto {
    /** Asks the custodian for its half. It refuses by throwing. */
    public interface Custodian {
        byte[] release(String shopOrigin, String orderRef, String enc, String sealed);
    }

    private final HpkeKey key;
    private final Custodian custodian;

    public DeliveryCrypto(HpkeKey key, Custodian custodian) {
        this.key = key;
        this.custodian = custodian;
    }

    public static DeliveryCrypto loadOrCreate(Path file, Custodian custodian) {
        return new DeliveryCrypto(HpkeKey.loadOrCreate(file), custodian);
    }

    static boolean wellFormed(String envelope) {
        return envelope.matches("v2(\\.[A-Za-z0-9_-]+){5}");
    }

    public String publicKey() {
        return key.publicKey();
    }

    String privateKeyForLab() {
        return key.privateKey();
    }

    public String open(String enc, String envelope, String shopOrigin, String orderRef) throws Exception {
        String[] part = envelope.split("\\.");
        byte[] aad = SplitKey.aad(shopOrigin, orderRef);
        // Own half first: a damaged envelope fails here and does not use up a release at the custodian.
        byte[] mine = key.open(enc, part[1], SplitKey.CARRIER_INFO, aad);
        byte[] theirs = custodian.release(shopOrigin, orderRef, part[2], part[3]);
        if (mine.length != 32 || theirs.length != 32) throw new IllegalStateException("bad key half");
        for (int i = 0; i < mine.length; i++) mine[i] ^= theirs[i];

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(mine, "AES"), new GCMParameterSpec(128, Secrets.unb64(part[4])));
        cipher.updateAAD(aad);
        return new String(cipher.doFinal(Secrets.unb64(part[5])), StandardCharsets.UTF_8);
    }
}
