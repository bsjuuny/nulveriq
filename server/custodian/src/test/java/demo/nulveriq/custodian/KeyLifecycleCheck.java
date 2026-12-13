package demo.nulveriq.custodian;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import static demo.nulveriq.custodian.KeyLifecycle.Action.*;
public class KeyLifecycleCheck {
    static Instant now = Instant.parse("2026-12-13T00:00:00Z");
    static final KeyLifecycle.Scope scope = new KeyLifecycle.Scope("shop", "order", "delivery");
    static final KeyPair pair;
    static { try { pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair(); } catch(Exception e) { throw new RuntimeException(e); } }
    static final Clock clock = new Clock() { public ZoneId getZone(){return ZoneOffset.UTC;} public Clock withZone(ZoneId z){return this;} public Instant instant(){return now;} };
    static KeyLifecycle.Grant grant(KeyLifecycle.Action action,long epoch,String c) { return new KeyLifecycle.Grant(scope,action,epoch,c,now,now.plusSeconds(30),UUID.randomUUID()); }
    static byte[] sign(KeyLifecycle.Grant g) throws Exception { var s=Signature.getInstance("Ed25519");s.initSign(pair.getPrivate());s.update(g.payload());return s.sign(); }
    static void apply(KeyLifecycle l,KeyLifecycle.Grant g) throws Exception {l.apply(g,sign(g),true);}
    interface Attempt {void run() throws Exception;}
    static void denied(String code,Attempt a) throws Exception {try{a.run();throw new AssertionError("accepted "+code);}catch(SecurityException e){if(!code.equals(e.getMessage()))throw e;}}
    public static void main(String[] args) throws Exception {
        var l=new KeyLifecycle(pair.getPublic(),clock); String a="a".repeat(64),b="b".repeat(64),c="c".repeat(64),d="d".repeat(64),e="e".repeat(64);
        var issue=grant(ISSUE,1,a); apply(l,issue); System.out.println("PASS issue");
        denied("replay",()->apply(l,issue)); System.out.println("PASS replay");
        denied("already_issued",()->apply(l,grant(ISSUE,1,a))); System.out.println("PASS duplicate issue");
        var r=grant(RELEASE,1,a); denied("offline",()->l.apply(r,sign(r),false)); System.out.println("PASS offline");
        var wrong=grant(RELEASE,1,b); denied("invalid_signature",()->l.apply(wrong,sign(r),true)); System.out.println("PASS tamper");
        apply(l,r); System.out.println("PASS release");
        try(var pool=Executors.newFixedThreadPool(32)){var tasks=new ArrayList<Callable<Boolean>>();for(int i=0;i<32;i++)tasks.add(()->{try{apply(l,grant(ROTATE,2,b));return true;}catch(SecurityException ex){return false;}});int n=0;for(var f:pool.invokeAll(tasks))if(f.get())n++;if(n!=1)throw new AssertionError(n);System.out.println("PASS concurrent rotation 1/32");}
        denied("stale_or_unknown",()->apply(l,grant(RELEASE,1,a))); System.out.println("PASS stale epoch");
        apply(l,grant(ROTATE,3,c));apply(l,grant(ROTATE,4,d));denied("rotation_rate",()->apply(l,grant(ROTATE,5,e))); System.out.println("PASS rate limit");
        var exp=grant(RELEASE,4,d);now=now.plusSeconds(3601);denied("invalid_time",()->apply(l,exp));System.out.println("PASS expiry");
        apply(l,grant(ROTATE,5,e));System.out.println("PASS rate recovery");
        apply(l,grant(REVOKE,5,e));denied("revoked",()->apply(l,grant(ROTATE,6,a)));denied("revoked",()->apply(l,grant(RELEASE,5,e)));System.out.println("PASS terminal revocation");
    }
}
