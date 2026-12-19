# Signed receipts and approval binding

Status: implemented in Rust (`src/signed.rs`), Python (`pca/signed.py`) and JavaScript (`implementations/javascript/src/signed.js`), with matching CLI commands and tests. The pure decision core and v1 decision/receipt schemas are unchanged. Key storage, clock reads, authorization data and replay storage remain outside the core package.

This note explores how to close two gaps in the version 1 design without adding clock, key or randomness dependence to the pure decision core:

1. A hash chain detects edits, but anyone who can rewrite the whole file can rebuild the chain or cut off the end.
2. An `approval_request` is a digest. It binds a request to an action, context and policy, but it is not a signed record, has no expiry and can be copied and reused.

## 1. Current v1 behavior

For a valid policy `P`, action `A` and context `C`, `decide(P, A, C)` returns a deterministic decision. When the effect is `ask`, the decision includes:

```json
{
  "action": "<action digest>",
  "context": "<context digest>",
  "policy": "<policy digest>",
  "schema": "pca.approval.v1"
}
```

`approval_request` is the digest of that object. The ledger stores each decision in a receipt:

```json
{
  "schema": "pca.receipt.v1",
  "seq": 1,
  "prev": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "decision": {},
  "hash": "sha256:..."
}
```

This already gives useful properties:

- Changing the action, context or policy changes `approval_request`.
- Changing any receipt field changes its hash and breaks the chain after it.
- Decisions are reproducible from the same inputs.

It does not give these properties:

- A writer can replace every receipt and recompute every hash.
- A writer can delete a suffix of receipts and still pass `verify-ledger`.
- An `ask` decision does not prove that a human approved it.
- A digest in `approval_request` has no expiration and no single-use state.

## 2. Boundary between pure decisions and the host

Keep the following split:

| Component | Responsibility | Must not do |
| --- | --- | --- |
| Pure decision core | Validate parsed inputs, evaluate rules, produce effect, provenance, digests and `approval_request` | Read wall-clock time, use randomness, load keys, sign, verify signatures, read or write files |
| Adapter | Turn a real tool call and trusted host state into an action and context | Take context or approval state from model output |
| Host | Own the clock, keys, approval store, replay state, ledger storage and execution of the action | Treat an unsigned file or a bare `ask` digest as approval |

The pure core stays deterministic. Expiry, single-use state and signatures are host-managed data around the decision.

## 3. Signed checkpoints

### 3.1 Checkpoint body

A host periodically signs a checkpoint over the ledger head:

```json
{
  "schema": "pca.checkpoint.v1",
  "ledger": "agent-gateway-prod",
  "seq": 42,
  "count": 42,
  "head": "sha256:<receipt hash at seq 42>",
  "issued_at": "2026-12-19T09:00:00Z"
}
```

Field rules:

- `ledger` is a non-empty host-chosen identifier. It prevents copying a checkpoint from one ledger into another.
- `seq` is the last receipt sequence number covered and MUST equal `count`.
- `head` MUST equal the `hash` of receipt `seq`. For an empty ledger, `seq` is 0, `count` is 0 and `head` is the genesis hash from `spec/v1.md`.
- `issued_at` is host clock metadata. The pure core does not read or produce it.

### 3.2 Signed envelope

```json
{
  "schema": "pca.signed_checkpoint.v1",
  "body": {
    "schema": "pca.checkpoint.v1",
    "ledger": "agent-gateway-prod",
    "seq": 42,
    "count": 42,
    "head": "sha256:<receipt hash at seq 42>",
    "issued_at": "2026-12-19T09:00:00Z"
  },
  "alg": "ed25519",
  "key_id": "ledger-key-2026-01",
  "sig": "base64url:<signature>"
}
```

The signature input MUST be:

```text
"pca.signed_checkpoint.v1\n" + canonical_bytes(body)
```

The domain prefix prevents a signature made for another protocol from being reused here. Ed25519 is the suggested default because signatures are small and verification is fast. A verifier MUST reject unknown `alg`, unknown `key_id`, malformed base64url and signatures that do not verify.

### 3.3 Verification and truncation

A verifier with a trusted public key:

1. Verifies the receipt chain and checks that `head` equals the hash at `seq`.
2. Verifies the checkpoint signature.
3. Checks that every checkpoint for the same `ledger` has a strictly increasing `seq`, and that a repeated `seq` never carries a different `head`.
4. Compares the newest verified checkpoint with its last known checkpoint for that ledger. A ledger shorter than a previously seen signed checkpoint is truncated.

Without step 4 or an external copy of the newest checkpoint, deletion of the tail is still invisible if the attacker can also hide newer checkpoints. Publish checkpoints outside the ledger writer's trust boundary: an append-only remote, a separate logging host, write-once storage or another audited system.

Checkpoints do not stop a writer from adding new receipts. They detect rewriting existing history or truncating below a known checkpoint. New receipts are still untrusted until the next checkpoint covers them.

### 3.4 Key rotation

Each checkpoint names a `key_id`. The verifier keeps a pinned map of trusted public keys and their validity ranges. Rotation adds a new key without invalidating old checkpoints. Revocation marks a key as no longer trusted for new checkpoints; artifacts signed by a revoked key remain suspect.

Losing a signing key must not allow silent re-signing under the same `key_id`. Retire the id and issue a new one.

## 4. Signed approval records

### 4.1 Approval body

A host records a human approval as signed data bound to the exact request digest:

```json
{
  "schema": "pca.approval_record.v1",
  "request": "sha256:<approval_request from the ask decision>",
  "approval_id": "apr-0001",
  "approver_key_id": "approver-key-ops-1",
  "granted_at": "2026-12-19T09:05:00Z",
  "expires_at": "2026-12-19T09:15:00Z",
  "single_use": true
}
```

The signed envelope is:

```json
{
  "schema": "pca.signed_approval.v1",
  "body": {
    "schema": "pca.approval_record.v1",
    "request": "sha256:<approval_request from the ask decision>",
    "approval_id": "apr-0001",
    "approver_key_id": "approver-key-ops-1",
    "granted_at": "2026-12-19T09:05:00Z",
    "expires_at": "2026-12-19T09:15:00Z",
    "single_use": true
  },
  "alg": "ed25519",
  "key_id": "approver-key-ops-1",
  "sig": "base64url:<signature>"
}
```

The signature input MUST be:

```text
"pca.signed_approval.v1\n" + canonical_bytes(body)
```

`request` MUST equal the `approval_request` produced when the host re-runs `decide` with its trusted policy, action and context. The host MUST NOT trust digests, effect or action details copied from the approval message. Recomputing the decision from trusted inputs ensures a modified action, context or policy cannot slip through.

A verifier MUST reject the approval when:

- the decision effect is not `ask`;
- the recomputed `approval_request` differs from `body.request`;
- `key_id` does not match `approver_key_id`;
- the signature does not verify under a trusted approver key;
- the approver key is not authorized for this action or environment by the host's own authorization data;
- `allowed_skew_seconds` is not finite, is negative or is greater than 86400 seconds (one day);
- `granted_at` is in the future beyond the allowed clock skew;
- `expires_at` is missing, not after `granted_at`, or earlier than the host clock plus skew;
- the approval was already consumed.

The pure decision core does not validate any of these fields. It has no clock and no key. It only produces the `approval_request` digest that the host binds the approval to.

### 4.2 Authorization is host data

PCA decides the effect. It does not decide who may approve. The host keeps a separate mapping from trusted approver keys to roles and allowed scopes, for example:

```json
{
  "approver-key-ops-1": {
    "roles": ["on-call"],
    "environments": ["production"]
  }
}
```

This mapping is host configuration, not part of a PCA policy. Keeping it separate avoids mixing "should this action run" with "who is allowed to say yes".

### 4.3 Expiry and single use

- Expiry uses the host clock only. Use short lifetimes and record the time the host observed.
- `single_use: true` requires an atomic consume operation. The host records `approval_id` as used in the same transaction that authorizes execution, or reserves it before execution with a clearly documented retry policy.
- A failed execution after consumption should require a fresh approval unless the host has an explicit idempotent retry design. Do not allow a reusable approval to be silently replayed on retries.
- Hosts with concurrent workers need a unique constraint on `approval_id` and an atomic insert or compare-and-swap. Checking a set in memory and then running the action is racy.
- Approvals with `single_use: false` may be useful for low-risk repeated actions, but the host must still enforce expiry and authorization.

### 4.4 What the human sees

A signature proves that a trusted approver key signed a digest. It does not prove the person understood what they approved. The approval UI should show the concrete action (for example the command text, file path or target URL), the policy rule and reason, the effect and the relevant context. Signing only a short digest without showing the details enables blind approval.

The approval UI and human process are outside PCA. Deployments should bind the signing key to an authenticated approver and require re-authentication before signing high-risk approvals.

## 5. Replay and attack cases

| Case | Expected outcome |
| --- | --- |
| Same signed approval used twice for one `ask` | Second attempt rejected by the single-use store |
| Approval reused for a different command, path or URL | Different action digest, so recomputed `approval_request` differs |
| Approval reused after the policy changes | Different policy digest, so recomputed `approval_request` differs |
| Policy rules reordered without semantic change | Policy digest changes. The host must request a fresh approval because the approval binds the full policy value |
| Approval copied to another host or environment | Context digest differs when context is in the decision. Host must also check approver scope and ledger identity |
| Approval edited to extend expiry or change approver | Signature verification fails |
| Approval past `expires_at` | Host rejects on clock check |
| Signature from one protocol or schema replayed into another | Domain separation changes the signed bytes |
| Attacker deletes the last receipts of a ledger | Detected when a newer signed checkpoint for that ledger exists outside the attacker's control |
| Attacker rewrites all receipts and rehashes the chain | Detected by checkpoint signature verification; the attacker cannot forge a checkpoint without the signing key |
| Attacker replays a checkpoint from another ledger | Rejected because `ledger` is signed in the checkpoint body |
| Attacker replays an older checkpoint after a newer one was seen | Rejected by strictly increasing checkpoint `seq` and the verifier's pinned state |
| Approver key is compromised | Signatures made by that key verify until revocation. Rotation, revocation and audit logs limit the damage; PCA cannot distinguish a human from a thief holding the key |
| Host clock is moved backwards | Expiry can be extended. Treat host clock as trusted; use monotonic audit time where possible and short lifetimes |
| Model invents an approval or context | Adapter and host only accept trusted host context and approvals from trusted keys |

## 6. Suggested implementation path

The pure decision core and the version 1 schemas can stay unchanged.

1. Add signing helpers outside the decision core, for example a host-side module that builds canonical checkpoint and approval bodies, signs them and verifies envelopes. Done in all three implementations.
2. Keep key loading, clock reads and replay storage in a host interface with explicit time and key parameters for tests. Done: the helpers take explicit keys, time and caller-owned consumed/authorization hooks.
3. Add a verification tool that checks receipts plus signed checkpoints given a trusted public-key map and an optional expected latest checkpoint. Done: `verify-checkpoints`, `sign-checkpoint`, `sign-approval` and `verify-approval` are available in the Rust, Python and JavaScript CLIs.
4. Add conformance-style test vectors for signed bodies and canonical signature inputs. Done: `spec/conformance/signed-vectors.json` fixes the exact signature bytes for a checkpoint and an approval, and each implementation also tests rejection cases and RFC 8032 Ed25519 vectors.
5. Document that verification of receipts and approvals is only as strong as the trust boundary around keys, clock, storage and the code that checks these rules. Covered in `README.md` and the module docstring.

## 7. Non-goals

- No blockchain or distributed consensus.
- No key management system inside the core package.
- No wall-clock fields inside `pca.decision.v1`.
- No claim that signatures prove human intent without a sound approval UI and authentication.
- No personal data in examples or test vectors.
