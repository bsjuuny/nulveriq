package demo.nulveriq.custodian;

import java.io.*;
import java.nio.channels.*;
import java.nio.file.*;
import java.security.*;
import java.time.*;
import java.util.*;

/** Single-host research journal. A trusted filesystem and clock are required. */
public final class DurableKeyLifecycle {
    private static final Object JVM_LOCK = new Object();
    private static final int MAX_EVENTS = 10000, MAX_BYTES = 32 * 1024 * 1024;
    private final Path file, lock;
    private final PublicKey authority;
    private final Clock clock;
    private record Event(Instant at, KeyLifecycle.Grant grant, byte[] signature) {}
    private static final class ReplayClock extends Clock {
        Instant now;
        public ZoneId getZone() { return ZoneOffset.UTC; }
        public Clock withZone(ZoneId zone) { return Clock.fixed(now, zone); }
        public Instant instant() { return now; }
    }
    public DurableKeyLifecycle(Path file, PublicKey authority, Clock clock) throws IOException {
        this.file = file.toAbsolutePath().normalize();
        this.lock = this.file.resolveSibling(this.file.getFileName() + ".lock");
        this.authority = Objects.requireNonNull(authority);
        this.clock = Objects.requireNonNull(clock);
        Files.createDirectories(this.file.getParent());
    }
    /** Call only during explicit first-time provisioning. Never auto-initialize on restart. */
    public void initialize() throws IOException {
        synchronized (JVM_LOCK) {
            try (var channel = FileChannel.open(lock, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                 var held = channel.lock()) {
                if (Files.exists(file)) throw new IOException("journal_exists");
                write(List.of());
            }
        }
    }
    /** The live signal must come from a trusted authority adapter, not from the requester. */
    public void apply(KeyLifecycle.Grant grant, byte[] signature, boolean authorityConnected)
            throws IOException, GeneralSecurityException {
        if (!authorityConnected) throw new SecurityException("offline");
        synchronized (JVM_LOCK) {
            try (var channel = FileChannel.open(lock, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                 var held = channel.lock()) {
                var events = read();
                var replay = new ReplayClock();
                var policy = new KeyLifecycle(authority, replay);
                Instant previous = Instant.MIN;
                for (var event : events) {
                    if (event.at().isBefore(previous)) throw new IOException("invalid_history");
                    replay.now = event.at();
                    policy.apply(event.grant(), event.signature(), true);
                    previous = event.at();
                }
                var now = clock.instant();
                if (now.isBefore(previous)) throw new SecurityException("clock_rollback");
                if (events.size() >= MAX_EVENTS) throw new IOException("journal_full");
                replay.now = now;
                policy.apply(grant, signature, true);
                events.add(new Event(now, grant, signature.clone()));
                write(events); // return success only after the new state is persisted
            }
        }
    }
    private ArrayList<Event> read() throws IOException {
        if (!Files.isRegularFile(file) || Files.size(file) > MAX_BYTES) throw new IOException("journal_unavailable");
        try (var in = new DataInputStream(new BufferedInputStream(Files.newInputStream(file)))) {
            if (in.readInt() != 0x4e514c32) throw new IOException("invalid_journal");
            int count = in.readInt();
            if (count < 0 || count > MAX_EVENTS) throw new IOException("invalid_count");
            var events = new ArrayList<Event>(count);
            for (int i = 0; i < count; i++) {
                var at = Instant.parse(in.readUTF());
                var scope = new KeyLifecycle.Scope(in.readUTF(), in.readUTF(), in.readUTF());
                var action = KeyLifecycle.Action.valueOf(in.readUTF());
                var grant = new KeyLifecycle.Grant(scope, action, in.readLong(), in.readUTF(),
                        Instant.parse(in.readUTF()), Instant.parse(in.readUTF()), UUID.fromString(in.readUTF()));
                var signature = in.readNBytes(64);
                if (signature.length != 64) throw new EOFException();
                events.add(new Event(at, grant, signature));
            }
            if (in.read() != -1) throw new IOException("trailing_data");
            return events;
        } catch (RuntimeException e) { throw new IOException("invalid_journal", e); }
    }
    private void write(List<Event> events) throws IOException {
        Path temp = Files.createTempFile(file.getParent(), "nq-journal-", ".tmp");
        try {
            try (var channel = FileChannel.open(temp, StandardOpenOption.WRITE);
                 var out = new DataOutputStream(new BufferedOutputStream(Channels.newOutputStream(channel)))) {
                out.writeInt(0x4e514c32); out.writeInt(events.size());
                for (var event : events) {
                    var g = event.grant();
                    out.writeUTF(event.at().toString()); out.writeUTF(g.scope().shop());
                    out.writeUTF(g.scope().order()); out.writeUTF(g.scope().purpose());
                    out.writeUTF(g.action().name()); out.writeLong(g.epoch()); out.writeUTF(g.commitment());
                    out.writeUTF(g.issued().toString()); out.writeUTF(g.expires().toString());
                    out.writeUTF(g.nonce().toString()); out.write(event.signature());
                }
                out.flush(); channel.force(true);
            }
            if (Files.size(temp) > MAX_BYTES) throw new IOException("journal_full");
            Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            try (var directory = FileChannel.open(file.getParent(), StandardOpenOption.READ)) { directory.force(true); }
        } finally { Files.deleteIfExists(temp); }
    }
}
