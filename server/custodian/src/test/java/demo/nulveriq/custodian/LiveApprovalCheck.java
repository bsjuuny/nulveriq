package demo.nulveriq.custodian;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import static demo.nulveriq.custodian.KeyLifecycle.Action.*;
public class LiveApprovalCheck {
    static final Instant now=Instant.parse("2026-12-13T00:00:00Z");
    static final KeyLifecycle.Scope scope=new KeyLifecycle.Scope("shop","order","delivery");
    static final String a="a".repeat(64),b="b".repeat(64);
    static final KeyPair pair;
    static {try{pair=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();}catch(Exception e){throw new RuntimeException(e);}}
    static LiveApproval.Answer sign(LiveApproval.Request r,long epoch)throws IOException {
        try{var s=Signature.getInstance("Ed25519");s.initSign(pair.getPrivate());s.update(new KeyLifecycle.Grant(r.scope(),r.action(),epoch,r.commitment(),now,now.plusSeconds(30),r.challenge()).payload());return new LiveApproval.Answer(epoch,now,now.plusSeconds(30),s.sign());}catch(GeneralSecurityException e){throw new IOException(e);}
    }
    interface Attempt{void run()throws Exception;}
    static void reject(Attempt x)throws Exception{try{x.run();throw new AssertionError("accepted");}catch(SecurityException|IOException expected){}}
    public static void main(String[] args)throws Exception{
        var dir=Files.createTempDirectory("nq-live-");try{
            var j=new DurableKeyLifecycle(dir.resolve("state"),pair.getPublic(),Clock.fixed(now,ZoneOffset.UTC));j.initialize();
            var normal=new LiveApproval(j,r->sign(r,r.epoch()==0?1:r.epoch()));normal.authorize(scope,ISSUE,1,a);System.out.println("PASS issued by independent key");
            normal.authorize(scope,RELEASE,0,a);System.out.println("PASS fresh signed challenge");
            var captured=new LiveApproval.Answer[1];var capture=new LiveApproval(j,r->captured[0]=sign(r,1));capture.authorize(scope,RELEASE,0,a);
            reject(()->new LiveApproval(j,r->captured[0]).authorize(scope,RELEASE,0,a));System.out.println("PASS cached response rejected");
            reject(()->new LiveApproval(j,r->{throw new IOException("offline");}).authorize(scope,RELEASE,0,a));System.out.println("PASS unavailable authority denies");
            reject(()->new LiveApproval(j,r->sign(new LiveApproval.Request(r.scope(),r.action(),r.epoch(),b,r.challenge()),1)).authorize(scope,RELEASE,0,a));System.out.println("PASS substituted commitment rejected");
            reject(()->new LiveApproval(j,r->sign(new LiveApproval.Request(new KeyLifecycle.Scope("shop","order","return"),r.action(),r.epoch(),r.commitment(),r.challenge()),1)).authorize(scope,RELEASE,0,a));System.out.println("PASS purpose substitution rejected");
            reject(()->new LiveApproval(j,r->sign(r,2)).authorize(scope,RELEASE,0,a));System.out.println("PASS unregistered epoch rejected");
            normal.authorize(scope,REVOKE,1,a);reject(()->normal.authorize(scope,RELEASE,0,a));System.out.println("PASS revoked scope denied despite fresh signature");
            try{LiveApproval.https(java.net.URI.create("http://localhost"));throw new AssertionError();}catch(IllegalArgumentException expected){}System.out.println("PASS insecure transport configuration rejected");
        }finally{try(var files=Files.walk(dir)){for(var p:files.sorted(Comparator.reverseOrder()).toList())Files.delete(p);}}
    }
}
