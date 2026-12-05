# Aegis Swarm Core — Constrained Autonomy and Dual Control

## Status
Reference implementation on branch security/dual-control-autonomy. This is not a production deployment or merged release.

## Autonomy model
Routine actions remain autonomous only within each registered immutable IntentContract and the existing Gatekeeper authorize/execute path. SwarmNode now accepts an AutonomyController and routes actions through it when supplied; without one, the node refuses any action on the protected-action list rather than silently bypassing dual control. AutonomyController adds a second approval layer for protected operations: policy/contract changes, privilege grants, production deployment, audit-history deletion, root-secret recovery or rotation, safety disablement, and autonomy resumption.

An emergency stop blocks all actions except resume_autonomy. Resumption is itself protected and requires two approvals. The stop is immediate in this process; production must persist halt state and enforce it at the external execution boundary.

## Two-human authorization
Two distinct key holders approve the exact canonical request digest, using one shared nonce and short expiry. Approvals cannot be transferred to a different request or replayed. Existing intent contracts and Gatekeeper still apply after approval; human approval does not bypass agent policy.

### Cryptographic caveat
The dependency-free reference uses HMAC-SHA256 approval signatures. HMAC requires the verifier to possess the signing secret, so it does not provide non-repudiation or strong separation of duties. This is for protocol exercise and tests, not production dual control. Production should use Ed25519 or another approved asymmetric signature scheme: each human signs with a private key held separately; the execution service stores only public verification keys. Prefer hardware-backed authenticators.

## Shamir recovery
split_secret(secret, n=2, threshold=2) uses Shamir Secret Sharing over GF(256). Neither share alone reconstructs the secret; both are required. The implementation supports threshold configurations up to 255 shares. Shamir protects recovery material only; it does not replace action signatures, authorization policy, or key custody. Deliver and store shares separately. Never put real shares, private keys, or root secrets in source control or audit logs.

## Hash-chain audit
Approval verification, emergency stop, halt rejection, and resumption are emitted through the existing AuditChain interface. The SHA-256 chain is tamper-evident, not tamper-proof. Production should add signed external checkpoints and write-once/append-only storage with independent retention.

## Required deployment controls
- Run effect handlers in a separate process/service behind the gate; Python module boundaries cannot stop direct function calls.
- Use asymmetric signatures and independent human authenticators.
- Persist halt state and approval nonce-consumption across restarts.
- Protect signing keys and Shamir shares separately; rehearse recovery.
- Require independent review and CI for protected-action policy changes.
- Add least-privilege OS/container boundaries, egress controls, and resource limits.
- Define break-glass procedures; emergency stop must never depend on swarm approval.

## Tests
tests/test_autonomy.py covers Shamir reconstruction, 3-of-5 threshold reconstruction, routine autonomy, dual approval, distinct holders, replay rejection, request binding, invalid signatures, emergency stop, dual-approved resumption, and SwarmNode protected-action refusal.

Run:
python3 -m unittest tests.test_autonomy -v
python3 run_tests.py

The existing repository baseline reports 55 tests; this feature adds 12 tests. CI must confirm the combined total and compatibility before merge.
