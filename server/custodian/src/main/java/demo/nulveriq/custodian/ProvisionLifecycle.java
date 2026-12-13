package demo.nulveriq.custodian;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.util.Base64;
/** Explicit first provisioning only; never use this to recover missing history. */
public final class ProvisionLifecycle {
    public static void main(String[] args) throws Exception {
        if(args.length!=2) throw new IllegalArgumentException("usage: journal-path authority-X509-base64");
        var key=KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(args[1])));
        new DurableKeyLifecycle(Path.of(args[0]),key,Clock.systemUTC()).initialize();
    }
}
