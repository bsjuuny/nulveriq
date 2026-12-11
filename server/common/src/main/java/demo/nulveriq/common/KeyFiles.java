package demo.nulveriq.common;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import java.nio.file.Files;
import java.nio.file.Path;

/** Development-only key storage: a plain file in the service's own data directory. */
public final class KeyFiles {
    private KeyFiles() {}

    public static ECKey loadOrCreateEcKey(Path file) {
        try {
            if (Files.exists(file)) return ECKey.parse(Files.readString(file));
            ECKey key = new ECKeyGenerator(Curve.P_256).keyIDFromThumbprint(true).generate();
            Files.createDirectories(file.getParent());
            Files.writeString(file, key.toJSONString());
            return key;
        } catch (Exception e) {
            throw new IllegalStateException("cannot load signing key " + file.getFileName(), e);
        }
    }
}
