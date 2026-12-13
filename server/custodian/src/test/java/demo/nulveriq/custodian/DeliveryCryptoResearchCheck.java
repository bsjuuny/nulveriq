package demo.nulveriq.custodian;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import static demo.nulveriq.custodian.KeyLifecycle.Action.*;

/** Real AES-GCM experiment, NOT wallet/HPKE integration. */
public class DeliveryCryptoResearchCheck {
    static final SecureRandom random=new SecureRandom();
    static byte[] random(int n){var b=new byte[n];random.nextBytes(b);return b;}
    static byte[] xor(byte[] a,byte[] b){var c=a.clone();for(int i=0;i<c.length;i++)c[i]^=b[i];return c;}
    static byte[] crypt(int mode,byte[] key,byte[] iv,byte[] aad,byte[] data)throws Exception{
        var cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(mode,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,iv));cipher.updateAAD(aad);return cipher.doFinal(data);
    }
    static void expectTag(byte[] key,byte[] iv,byte[] aad,byte[] data)throws Exception{try{crypt(Cipher.DECRYPT_MODE,key,iv,aad,data);throw new AssertionError("accepted wrong key or context");}catch(AEADBadTagException expected){}}
    public static void main(String[] args)throws Exception{
        var data="synthetic delivery address".getBytes(StandardCharsets.UTF_8);
        var k1=random(32);var k2=random(32);var a1=random(32);var a2=random(32);var b1=xor(k1,a1);var b2=xor(k2,a2);
        var iv1=random(12);var iv2=random(12);var aad1="shop/order/delivery/1".getBytes(StandardCharsets.UTF_8);var aad2="shop/order/delivery/2".getBytes(StandardCharsets.UTF_8);
        var old=crypt(Cipher.ENCRYPT_MODE,k1,iv1,aad1,data);var fresh=crypt(Cipher.ENCRYPT_MODE,k2,iv2,aad2,data);
        if(!Arrays.equals(data,crypt(Cipher.DECRYPT_MODE,xor(a2,b2),iv2,aad2,fresh)))throw new AssertionError();System.out.println("PASS new split key decrypts");
        expectTag(xor(a1,b1),iv2,aad2,fresh);System.out.println("PASS old key rejected");
        expectTag(xor(a1,b2),iv2,aad2,fresh);System.out.println("PASS mixed shares rejected");
        expectTag(k2,iv2,aad1,fresh);System.out.println("PASS wrong epoch context rejected");
        if(!Arrays.equals(data,crypt(Cipher.DECRYPT_MODE,k1,iv1,aad1,old)))throw new AssertionError();System.out.println("PASS known limitation: copied old key and ciphertext still decrypt");
        var pair=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();var now=Instant.parse("2026-12-13T00:00:00Z");var clock=Clock.fixed(now,ZoneOffset.UTC);
        var dir=Files.createTempDirectory("nq-gate-");try{
            var l=new DurableKeyLifecycle(dir.resolve("state"),pair.getPublic(),clock);l.initialize();var gate=new DeliveryReleaseGate(l);
            var scope=new KeyLifecycle.Scope("shop","order","delivery");var commitment=DeliveryReleaseGate.commitment("enc","sealed");
            var issue=new KeyLifecycle.Grant(scope,ISSUE,1,commitment,now,now.plusSeconds(30),UUID.randomUUID());l.apply(issue,sign(pair,issue),true);
            var release=new KeyLifecycle.Grant(scope,RELEASE,1,commitment,now,now.plusSeconds(30),UUID.randomUUID());var sig=sign(pair,release);
            try{gate.authorize("shop","order","delivery","enc","altered",release,sig,true);throw new AssertionError();}catch(SecurityException e){if(!"release_binding".equals(e.getMessage()))throw e;}System.out.println("PASS altered sealed half rejected");
            try{gate.authorize("shop","order","return","enc","sealed",release,sig,true);throw new AssertionError();}catch(SecurityException e){if(!"release_binding".equals(e.getMessage()))throw e;}System.out.println("PASS wrong purpose rejected");
            gate.authorize("shop","order","delivery","enc","sealed",release,sig,true);System.out.println("PASS exact signed release");
            try{gate.authorize("shop","order","delivery","enc","sealed",release,sig,true);throw new AssertionError();}catch(SecurityException e){if(!"replay".equals(e.getMessage()))throw e;}System.out.println("PASS release replay rejected");
        }finally{try(var files=Files.walk(dir)){for(var p:files.sorted(Comparator.reverseOrder()).toList())Files.delete(p);}}
    }
    static byte[] sign(KeyPair pair,KeyLifecycle.Grant g)throws Exception{var s=Signature.getInstance("Ed25519");s.initSign(pair.getPrivate());s.update(g.payload());return s.sign();}
}
