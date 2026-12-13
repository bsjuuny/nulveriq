# Delivery lifecycle: stage 2 (research only)

Java 21 standalone execution on Linux: DurableKeyLifecycleCheck 13 PASS lines; DeliveryCryptoResearchCheck 9 PASS lines. The latter includes a check that demonstrates a known limitation, not an additional security guarantee.

The journal reconstructs the signed policy, persists decisions before returning success, uses a single-host file lock and atomic replacement with fsync, refuses a missing/corrupted journal, and rejects clock rollback relative to the last accepted event. The experiment reopens the file using new instances; it does not simulate a power cut, real multi-process or multi-host contention, or actual network failure. Journal initialization must be a separate trusted provisioning operation. A trusted clock/filesystem and non-rollbackable external checkpoint are still necessary. No protection from restoring a valid old file, malicious event truncation, journal deletion followed by authorized reprovisioning, compromised authority, or copied plaintext. The bounded 10,000-event / 32 MiB research journal rewrites history and is not scalable; it must fail closed when full. Use transactional durable storage and externally witnessed checkpoints for deployment.

DeliveryReleaseGate binds a signed RELEASE to shop, order, purpose and the hash of the exact sealed custodian half. It is not called by the existing release API. The old API still behaves as before; do not assume it enforces this policy. The caller-supplied connectivity signal is an internal test seam, NOT an independent freshness proof. AES-256-GCM key rotation with synthetic data demonstrates independent keys and shares; it is not integrated into the wallet, HPKE envelope or carrier. The complete envelope and epoch still need binding; a compromised carrier can retain a complete key or plaintext. Return issuance requires independent authorization.

Reproduce from root, using a JDK 21 and a local filesystem supporting atomic move and directory fsync:

```sh
set -eu
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac -d "$out" server/custodian/src/main/java/demo/nulveriq/custodian/KeyLifecycle.java server/custodian/src/main/java/demo/nulveriq/custodian/DurableKeyLifecycle.java server/custodian/src/main/java/demo/nulveriq/custodian/DeliveryReleaseGate.java server/custodian/src/test/java/demo/nulveriq/custodian/KeyLifecycleCheck.java server/custodian/src/test/java/demo/nulveriq/custodian/DurableKeyLifecycleCheck.java server/custodian/src/test/java/demo/nulveriq/custodian/DeliveryCryptoResearchCheck.java
for check in KeyLifecycleCheck DurableKeyLifecycleCheck DeliveryCryptoResearchCheck; do
  java -cp "$out" "demo.nulveriq.custodian.$check"
done
```

Release blockers: authenticated independent authority and current status, real wallet re-encryption and atomic epoch activation, mandatory gate on all existing release paths, rollback protection, real offline/reconnect and full Gradle/web regression testing. No deployment or main merge. No real personal data.
