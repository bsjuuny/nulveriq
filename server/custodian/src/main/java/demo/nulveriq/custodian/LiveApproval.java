package demo.nulveriq.custodian;

import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.security.*;
import java.time.*;
import java.util.*;

/** Challenge-bound independent approval client. No cached or local fallback. */
public final class LiveApproval {
    public record Request(KeyLifecycle.Scope scope, KeyLifecycle.Action action, long epoch,
                          String commitment, UUID challenge) {
        public byte[] payload() throws IOException {
            var buffer = new ByteArrayOutputStream();
            try (var out = new DataOutputStream(buffer)) {
                out.writeUTF("NULVERIQ/approval-request/v1"); out.writeUTF(scope.shop());
                out.writeUTF(scope.order()); out.writeUTF(scope.purpose()); out.writeUTF(action.name());
                out.writeLong(epoch); out.writeUTF(commitment); out.writeUTF(challenge.toString());
            }
            return buffer.toByteArray();
        }
    }
    public record Answer(long epoch, Instant issued, Instant expires, byte[] signature) {}
    @FunctionalInterface public interface Transport { Answer ask(Request request) throws IOException, InterruptedException; }
    private final DurableKeyLifecycle journal;
    private final Transport transport;
    public LiveApproval(DurableKeyLifecycle journal, Transport transport) {
        this.journal=Objects.requireNonNull(journal); this.transport=Objects.requireNonNull(transport);
    }
    public void authorize(KeyLifecycle.Scope scope, KeyLifecycle.Action action, long epoch, String commitment)
            throws IOException, GeneralSecurityException, InterruptedException {
        if (scope == null || action == null || scope.shop().isBlank() || scope.shop().length()>100
                || !scope.order().matches("[A-Za-z0-9_-]{1,40}")
                || !Set.of("delivery","return").contains(scope.purpose())
                || commitment == null || !commitment.matches("[0-9a-f]{64}")
                || (action == KeyLifecycle.Action.RELEASE ? epoch != 0 : epoch < 1))
            throw new SecurityException("invalid_request");
        var request=new Request(scope,action,epoch,commitment,UUID.randomUUID());
        var answer=transport.ask(request);
        if(answer==null || answer.epoch()<1 || (epoch!=0 && epoch!=answer.epoch())
                || answer.issued()==null || answer.expires()==null || answer.signature()==null || answer.signature().length!=64)
            throw new SecurityException("invalid_answer");
        var grant=new KeyLifecycle.Grant(scope,action,answer.epoch(),commitment,answer.issued(),answer.expires(),request.challenge());
        journal.apply(grant,answer.signature(),true);
    }
    public static Transport https(URI uri) {
        if(!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost()==null || uri.getUserInfo()!=null || uri.getFragment()!=null)
            throw new IllegalArgumentException("HTTPS authority required");
        var http=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).followRedirects(HttpClient.Redirect.NEVER).build();
        return request -> {
            var future=http.sendAsync(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5))
                    .header("Content-Type","application/octet-stream").POST(HttpRequest.BodyPublishers.ofByteArray(request.payload())).build(),
                    info -> new BoundedBody());
            HttpResponse<byte[]> response;
            try { response=future.get(5,java.util.concurrent.TimeUnit.SECONDS); }
            catch(java.util.concurrent.TimeoutException | java.util.concurrent.ExecutionException e){future.cancel(true);throw new IOException("authority_unavailable",e);}
            catch(InterruptedException e){future.cancel(true);throw e;}
            if(response.statusCode()!=200 || response.body().length!=88) throw new IOException("authority_denied");
            try(var in=new DataInputStream(new ByteArrayInputStream(response.body()))) {
                return new Answer(in.readLong(),Instant.ofEpochMilli(in.readLong()),Instant.ofEpochMilli(in.readLong()),in.readNBytes(64));
            }
        };
    }
    private static final class BoundedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final java.util.concurrent.CompletableFuture<byte[]> result=new java.util.concurrent.CompletableFuture<>();
        private final ByteArrayOutputStream bytes=new ByteArrayOutputStream(88);
        private java.util.concurrent.Flow.Subscription subscription;
        public java.util.concurrent.CompletionStage<byte[]> getBody(){return result;}
        public void onSubscribe(java.util.concurrent.Flow.Subscription s){subscription=s;s.request(1);}
        public void onNext(java.util.List<java.nio.ByteBuffer> buffers){
            for(var b:buffers){if(b.remaining()>88-bytes.size()){subscription.cancel();result.completeExceptionally(new IOException("authority_response_size"));return;}
                byte[] chunk=new byte[b.remaining()];b.get(chunk);bytes.writeBytes(chunk);}
            subscription.request(1);
        }
        public void onError(Throwable error){result.completeExceptionally(error);}
        public void onComplete(){result.complete(bytes.toByteArray());}
    }
}
