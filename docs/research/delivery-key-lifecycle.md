# Delivery key lifecycle research (stage 1)

This is an isolated Java 21 policy module, NOT connected to the existing ReleaseService or API.
Existing release behavior is unchanged. Do not deploy this as a security control.

Run the dependency-free test harness from the repository root:
```sh
out=$(mktemp -d)
javac -d "$out" server/custodian/src/main/java/demo/nulveriq/custodian/KeyLifecycle.java server/custodian/src/test/java/demo/nulveriq/custodian/KeyLifecycleCheck.java
java -cp "$out" demo.nulveriq.custodian.KeyLifecycleCheck
rm -rf "$out"
```

Local Java 21 check: 12 PASS lines, including exactly 1 of 32 concurrent rotations.
Ed25519 grants bind shop/order/purpose/action/epoch/commitment/expiry/nonce.
The 60-second maximum grant lifetime and three rotations per hour are experimental.
The connected boolean is a placeholder for trusted live authority verification, not proof of freshness.
Commitment values in tests are dummy strings, not actual ciphertext hashes.
This does not generate or rotate actual encryption keys, verify fresh ciphertext, or protect copied keys.
State, nonce history and rate limits are in memory: restarts, rollback and multiple processes are NOT protected.
Next: durable transactional state with rollback protection, authenticated independent approval and revocation,
wallet re-encryption and ciphertext commitment validation, mandatory release gate (no legacy bypass),
separate return authorization, integration and full Gradle regression tests. No local transport expansion.
