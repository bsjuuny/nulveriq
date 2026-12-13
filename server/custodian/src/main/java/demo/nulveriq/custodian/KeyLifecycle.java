package demo.nulveriq.custodian;

import java.io.*;
import java.security.*;
import java.time.*;
import java.util.*;

/** Research policy only. Process-local state; not a production authorization store. */
public final class KeyLifecycle {
    public enum Action { ISSUE, ROTATE, RELEASE, REVOKE }
    public record Scope(String shop, String order, String purpose) {
        public Scope { Objects.requireNonNull(shop); Objects.requireNonNull(order); Objects.requireNonNull(purpose); }
    }
    public record Grant(Scope scope, Action action, long epoch, String commitment,
                        Instant issued, Instant expires, UUID nonce) {
        public byte[] payload() throws IOException {
            var b = new ByteArrayOutputStream();
            try (var out = new DataOutputStream(b)) {
                out.writeUTF("NULVERIQ/lifecycle/v1"); out.writeUTF(scope.shop());
                out.writeUTF(scope.order()); out.writeUTF(scope.purpose()); out.writeUTF(action.name());
                out.writeLong(epoch); out.writeUTF(commitment);
                out.writeUTF(issued.toString()); out.writeUTF(expires.toString()); out.writeUTF(nonce.toString());
            }
            return b.toByteArray();
        }
    }
    private record State(long epoch, String commitment, boolean revoked) {}
    private final PublicKey authority;
    private final Clock clock;
    private final Map<Scope, State> states = new HashMap<>();
    private final Set<UUID> used = new HashSet<>();
    private final Map<Scope, ArrayDeque<Instant>> rotations = new HashMap<>();
    public KeyLifecycle(PublicKey authority, Clock clock) {
        this.authority = Objects.requireNonNull(authority); this.clock = Objects.requireNonNull(clock);
    }
    /** True only on a trusted, currently connected approval path, never a client flag. */
    public synchronized void apply(Grant g, byte[] signature, boolean authorityConnected) throws GeneralSecurityException, IOException {
        if (!authorityConnected) throw new SecurityException("offline");
        var now = clock.instant();
        if (!g.expires().isAfter(now) || g.issued().isAfter(now) || !g.expires().isAfter(g.issued())
                || Duration.between(g.issued(), g.expires()).compareTo(Duration.ofSeconds(60)) > 0)
            throw new SecurityException("invalid_time");
        if (!g.commitment().matches("[0-9a-f]{64}") || g.epoch() < 1) throw new SecurityException("invalid_grant");
        var verifier = Signature.getInstance("Ed25519"); verifier.initVerify(authority); verifier.update(g.payload());
        if (!verifier.verify(signature)) throw new SecurityException("invalid_signature");
        if (used.contains(g.nonce())) throw new SecurityException("replay");
        var state = states.get(g.scope());
        if (state != null && state.revoked()) throw new SecurityException("revoked");
        switch (g.action()) {
            case ISSUE -> {
                if (state != null || g.epoch() != 1) throw new SecurityException("already_issued");
                states.put(g.scope(), new State(1, g.commitment(), false));
            }
            case ROTATE -> {
                if (state == null || state.epoch() == Long.MAX_VALUE || g.epoch() != state.epoch() + 1
                        || state.commitment().equals(g.commitment())) throw new SecurityException("invalid_rotation");
                var history = rotations.computeIfAbsent(g.scope(), s -> new ArrayDeque<>());
                while (!history.isEmpty() && !history.peekFirst().isAfter(now.minus(Duration.ofHours(1)))) history.removeFirst();
                if (history.size() >= 3) throw new SecurityException("rotation_rate");
                history.addLast(now); states.put(g.scope(), new State(g.epoch(), g.commitment(), false));
            }
            case RELEASE, REVOKE -> {
                if (state == null || state.epoch() != g.epoch() || !state.commitment().equals(g.commitment()))
                    throw new SecurityException("stale_or_unknown");
                if (g.action() == Action.REVOKE) states.put(g.scope(), new State(state.epoch(), state.commitment(), true));
            }
        }
        used.add(g.nonce());
    }
}
