package demo.nulveriq.custodian;

import demo.nulveriq.common.ApiException;
import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.util.Base64;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

/** Mandatory research-branch HTTP boundary. No demo fallback or automatic journal initialization. */
@Service
public final class ApprovalBoundary {
    private final ReleaseService releases;
    private final LiveApproval approval;
    public ApprovalBoundary(ReleaseService releases, Clock clock,
            @Value("${nq.data-dir}") String dir,
            @Value("${nq.approval-url:}") String url,
            @Value("${nq.approval-public-key:}") String publicKey) throws IOException, GeneralSecurityException {
        this.releases=releases;
        if (url.isBlank() || publicKey.isBlank()) { approval=null; return; }
        var authority=KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(publicKey)));
        approval=new LiveApproval(new DurableKeyLifecycle(Path.of(dir,"lifecycle.journal"),authority,clock),LiveApproval.https(URI.create(url)));
    }
    public synchronized String release(String shop,String order,String purpose,String enc,String sealed) {
        approve(shop,order,purpose,KeyLifecycle.Action.RELEASE,0,enc,sealed);
        return releases.release(shop,order,enc,sealed);
    }
    public synchronized void transition(String shop,String order,String purpose,KeyLifecycle.Action action,long epoch,String enc,String sealed) {
        if(action==null || action==KeyLifecycle.Action.RELEASE) throw new ApiException(HttpStatus.BAD_REQUEST,"invalid_transition");
        approve(shop,order,purpose,action,epoch,enc,sealed);
    }
    private void approve(String shop,String order,String purpose,KeyLifecycle.Action action,long epoch,String enc,String sealed) {
        if(shop==null || order==null || purpose==null || enc==null || sealed==null || enc.length()>200 || sealed.length()>200)
            throw new ApiException(HttpStatus.BAD_REQUEST,"invalid_approval_request");
        if(approval==null) throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE,"approval_unavailable");
        try {
            approval.authorize(new KeyLifecycle.Scope(shop,order,purpose),action,epoch,DeliveryReleaseGate.commitment(enc,sealed));
        } catch(SecurityException | GeneralSecurityException e) {
            throw new ApiException(HttpStatus.FORBIDDEN,"approval_refused");
        } catch(InterruptedException e) {
            Thread.currentThread().interrupt(); throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE,"approval_unavailable");
        } catch(IOException e) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE,"approval_unavailable");
        }
    }
}
