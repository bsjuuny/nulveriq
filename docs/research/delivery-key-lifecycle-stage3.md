# Delivery key lifecycle: stage 3 (research, not deployable)

The existing custodian HTTP release route now calls ApprovalBoundary before opening a key half. No configured authority, unavailable authority, missing journal, invalid signature, stale epoch or revoked state means denial. The previous carrier API request shape defaults to delivery; it does not infer return authority. The new lifecycle route requests an independently approved ISSUE, ROTATE or REVOKE, and cannot request a RELEASE. The carrier token is not proof of user authorization.

LiveApproval sends a fresh UUID challenge over HTTPS to a configured independent authority. Its pinned Ed25519 public key verifies a signature over the exact scope/action/epoch/commitment/times/challenge in KeyLifecycle.Grant.payload(). No cached signature or offline bypass is accepted. An authority response is exactly 88 bytes: big-endian signed 64-bit epoch, issued and expires timestamps in epoch milliseconds, then the 64-byte Ed25519 signature. The signed grant uses the Instants reconstructed from those milliseconds. A release request epoch of zero asks the authority for the current epoch; the journal still checks the result. The request binary format is LiveApproval.Request.payload(). Response size and time are bounded, redirects disallowed.

Set NQ_APPROVAL_URL and NQ_APPROVAL_PUBLIC_KEY (base64 X.509 Ed25519 public key) only for a separately controlled authority. Explicitly provision the journal once using ProvisionLifecycle with the path and public key; never reinitialize missing history. No private keys or authority service implementation are included. The actual authority must independently verify user consent and current shipment/return state, authenticate callers, and maintain its own trusted durable state. HTTPS client authentication and real TLS interoperability remain to be designed and tested. A signature is only evidence of the signing authority's decision, not proof that its decision was correct.

Java 21 local standalone checks: 43 expected outcomes (12 policy, 13 durability, 9 crypto/binding, 9 live approval); includes one documented old-ciphertext limitation. The new checks use an in-process test signing authority, not a live HTTPS server. Reproduce from the repository root:

```sh
set -eu
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
src=server/custodian/src/main/java/demo/nulveriq/custodian/
tests=server/custodian/src/test/java/demo/nulveriq/custodian/
javac -d "$out" "${src}KeyLifecycle.java" "${src}DurableKeyLifecycle.java" "${src}DeliveryReleaseGate.java" "${src}LiveApproval.java" "${src}ProvisionLifecycle.java" "${tests}KeyLifecycleCheck.java" "${tests}DurableKeyLifecycleCheck.java" "${tests}DeliveryCryptoResearchCheck.java" "${tests}LiveApprovalCheck.java"
for check in KeyLifecycleCheck DurableKeyLifecycleCheck DeliveryCryptoResearchCheck LiveApprovalCheck; do
  java -cp "$out" "demo.nulveriq.custodian.$check"
done
```

The Spring HTTP wiring is a source change only: Gradle build, HTTP integration, and end-to-end regression remain unverified. With no authority configured, old demo delivery reveals intentionally fail closed, rather than silently using old authorization. This does not yet integrate the wallet's encryption or carrier return purpose, bind the entire envelope, guarantee transactional cross-service activation, prevent journal rollback or full-key retention, or eliminate authorization-to-release races with an external authority. The underlying ReleaseService remains a lower-level primitive, not a guarded public API; audit all call sites and enforce transactionality before release. No main merge, production deployment, or real personal data.
