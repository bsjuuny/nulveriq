package demo.nulveriq.custodian;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import static demo.nulveriq.custodian.KeyLifecycle.Action.*;
public class DurableKeyLifecycleCheck {
    static volatile Instant now=Instant.parse("2026-12-13T00:00:00Z");
    static final Clock clock=new Clock(){public ZoneId getZone(){return ZoneOffset.UTC;}public Clock withZone(ZoneId z){return Clock.fixed(now,z);}public Instant instant(){return now;}};
    static final KeyLifecycle.Scope scope=new KeyLifecycle.Scope("shop","order","delivery");
    static final String a="a".repeat(64),b="b".repeat(64),c="c".repeat(64),d="d".repeat(64),e="e".repeat(64);
    static final KeyPair pair;
    static {try{pair=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();}catch(Exception e){throw new RuntimeException(e);}}
    static KeyLifecycle.Grant grant(KeyLifecycle.Action action,long epoch,String commitment){return new KeyLifecycle.Grant(scope,action,epoch,commitment,now,now.plusSeconds(30),UUID.randomUUID());}
    static byte[] sign(KeyLifecycle.Grant g)throws Exception{var s=Signature.getInstance("Ed25519");s.initSign(pair.getPrivate());s.update(g.payload());return s.sign();}
    static void apply(DurableKeyLifecycle l,KeyLifecycle.Grant g)throws Exception{l.apply(g,sign(g),true);}
    interface Attempt{void run()throws Exception;}
    static void denied(String code,Attempt attempt)throws Exception{try{attempt.run();throw new AssertionError("accepted "+code);}catch(SecurityException|IOException ex){if(!code.equals(ex.getMessage()))throw ex;}System.out.println("PASS "+code);}
    public static void main(String[] args)throws Exception{
        var dir=Files.createTempDirectory("nq-check-");var path=dir.resolve("state.bin");
        try{
            var first=new DurableKeyLifecycle(path,pair.getPublic(),clock);
            denied("journal_unavailable",()->apply(first,grant(ISSUE,1,a)));
            first.initialize();denied("journal_exists",first::initialize);
            var issue=grant(ISSUE,1,a);apply(first,issue);
            var second=new DurableKeyLifecycle(path,pair.getPublic(),clock);
            denied("replay",()->apply(second,issue));
            try(var pool=Executors.newFixedThreadPool(32)){
                var tasks=new ArrayList<Callable<Boolean>>();for(int i=0;i<32;i++){var l=i%2==0?first:second;tasks.add(()->{try{apply(l,grant(ROTATE,2,b));return true;}catch(SecurityException ex){if(!"invalid_rotation".equals(ex.getMessage()))throw ex;return false;}});}
                int n=0;for(var f:pool.invokeAll(tasks))if(f.get())n++;if(n!=1)throw new AssertionError(n);System.out.println("PASS concurrent 1/32 across two instances");
            }
            denied("stale_or_unknown",()->apply(first,grant(RELEASE,1,a)));
            apply(first,grant(ROTATE,3,c));apply(second,grant(ROTATE,4,d));
            var third=new DurableKeyLifecycle(path,pair.getPublic(),clock);
            denied("rotation_rate",()->apply(third,grant(ROTATE,5,e)));
            var old=now;now=now.minusSeconds(1);denied("clock_rollback",()->apply(third,grant(RELEASE,4,d)));now=old;
            var expired=grant(RELEASE,4,d);now=now.plusSeconds(3601);denied("invalid_time",()->apply(third,expired));
            var fresh=grant(ROTATE,5,e);denied("offline",()->third.apply(fresh,sign(fresh),false));apply(third,fresh);System.out.println("PASS reconnect and rotate");
            apply(third,grant(REVOKE,5,e));var restarted=new DurableKeyLifecycle(path,pair.getPublic(),clock);
            denied("revoked",()->apply(restarted,grant(RELEASE,5,e)));
            Files.write(path,new byte[]{1,2,3,4});denied("invalid_journal",()->apply(restarted,grant(ISSUE,1,a)));
            Files.delete(path);denied("journal_unavailable",()->apply(restarted,grant(ISSUE,1,a)));
        }finally{try(var files=Files.walk(dir)){for(var p:files.sorted(Comparator.reverseOrder()).toList())Files.delete(p);}}
    }
}
