package demo.nulveriq.custodian;
import java.io.*;
import java.security.*;
import java.util.*;

/** Binds a release to the exact sealed custodian half. No transport or authority implementation here. */
public final class DeliveryReleaseGate {
    private final DurableKeyLifecycle lifecycle;
    public DeliveryReleaseGate(DurableKeyLifecycle lifecycle) { this.lifecycle=Objects.requireNonNull(lifecycle); }
    public static String commitment(String enc,String sealed) throws GeneralSecurityException, IOException {
        var bytes=new ByteArrayOutputStream();
        try(var out=new DataOutputStream(bytes)){out.writeUTF("NULVERIQ/custodian-half/v1");out.writeUTF(enc);out.writeUTF(sealed);}
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes.toByteArray()));
    }
    public void authorize(String shop,String order,String purpose,String enc,String sealed,
                          KeyLifecycle.Grant grant,byte[] signature,boolean authorityConnected)
            throws IOException, GeneralSecurityException {
        if(grant==null || signature==null || grant.action()!=KeyLifecycle.Action.RELEASE
                || !new KeyLifecycle.Scope(shop,order,purpose).equals(grant.scope())
                || !commitment(enc,sealed).equals(grant.commitment())) throw new SecurityException("release_binding");
        lifecycle.apply(grant,signature,authorityConnected);
    }
}
