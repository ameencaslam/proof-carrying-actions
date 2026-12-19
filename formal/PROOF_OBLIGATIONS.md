# Proof Obligations

This document states what a verified implementation of Proof-Carrying Actions should prove.

A Lean 4 model in [lean/](lean/README.md) now checks obligations P1 to P7 for the pure decision core over parsed, canonicalized values. The model, its trust-boundary note and a generated-case comparison against the Python reference are in `formal/lean/`. The full system remains unproven: parsing, validation, canonical encoding, SHA-256, file IO, the ledger, CLI and host behavior are trusted or tested only.

## Model

For a valid policy `P`, action `A` and context `C`, let `D = decide(P, A, C)`.

The trusted computing base for the full system includes:

- The JSON parser and canonical encoder
- SHA-256
- The Python runtime or another language runtime
- The operating system and hardware
- The adapter that builds the action and trusted context
- The caller that obeys the decision

A proof of `decide` alone does not prove those parts.

## Obligations for the pure decision core

### P1. Total decision

For every valid `P`, `A` and `C`, `decide` returns exactly one decision object. It does not raise an error, hang or return more than one effect.

Invalid inputs are rejected before `decide` and produce a validation error.

### P2. Determinism and canonical binding

If two inputs have the same canonical JSON values, they produce the same effect, reason, winning rule, matched rules and digests.

The result does not depend on object key insertion order, rule list order, locale, environment variables, wall-clock time, random values or operating system.

### P3. Rule-order invariance

Permuting `P.rules` does not change `effect`, `reason`, `rule` or `matched_rules`. The `policy.digest` may change because it binds to the full policy value, including the rule list order. This should be intentional and documented.

### P4. Precedence

Let `M` be the set of matched rules.

- If any rule in `M` has effect `deny`, the decision effect is `deny`.
- Otherwise, if any rule in `M` has effect `ask`, the decision effect is `ask`.
- Otherwise, if any rule in `M` has effect `allow`, the decision effect is `allow`.
- Otherwise, the decision effect is `P.default`.

### P5. Rule provenance

`matched_rules` is exactly the sorted list of ids of all rules in `M`, with no duplicates.

If `M` is non-empty, `rule` is the lexicographically smallest id among matched rules with the winning effect, and `reason` equals that rule's reason. If `M` is empty, `rule` is null and `reason` is the fixed default reason.

### P6. Type safety

Strict equality never treats booleans as integers. Numeric comparisons never accept booleans, strings, arrays, objects or null. Missing fields fail normal conditions. `exists: false` passes only when the field is missing. `not` inverts the result of its inner condition.

### P7. Approval binding

If the effect is `ask`, `approval_request` is the digest of the action digest, context digest, policy digest and approval schema. Changing any of those inputs changes the approval request.

If the effect is `allow` or `deny`, `approval_request` is null.

### P8. Receipt chain

For a ledger with `n` valid receipts:

- Receipt `i` has `seq = i`.
- Receipt 1 has the genesis previous hash.
- Receipt `i > 1` has `prev` equal to receipt `i - 1`'s hash.
- Each receipt hash equals the digest of its schema, sequence, previous hash and decision.
- Verification accepts a valid chain and rejects a changed decision, changed sequence, changed previous hash or changed receipt hash.
- Appending refuses to extend a chain that fails verification.

Truncation, deletion of a suffix and a complete rebuild of every hash are outside this obligation without an external anchor or signature.

### P9. Cross-language conformance

Any implementation of version 1 returns the same `effect`, `rule` and `matched_rules` as the reference engine for every conformance vector, and uses the same canonical JSON bytes and digests.

## Why the full system is not proven

Several limits are real today:

1. **The toolchain is a research preview.** Rattle can verify small programs, but its frontend is trusted, its proof kernel is new and has known holes, and it targets x86-64 Linux only. A proof from source to that target still rests on those assumptions.
2. **The code is not only the pure core.** JSON parsing, validation, canonical encoding, file IO and the CLI are outside a small pure decision function. Proving `decide` alone would leave the boundaries trusted.
3. **Proof engineering effort is large.** Conditions, field lookup, nested `not`, precedence, provenance and ledger rules all need precise models and proofs. Version 0.1.0 has executable tests, not proofs.
4. **Bootstrap cost.** A full Rattle bootstrap is documented as hours of work with high memory use. That is a resource floor for this environment, not a limit of the design.

## Suggested path

1. Extract a small typed decision core over already-parsed policies, actions and contexts. Exclude JSON parsing and IO from the first proof.
2. Model conditions as a finite expression tree and prove P1 to P7 for that core.
3. Prove canonical encoding separately, or verify a bounded encoder and hash interface under stated assumptions.
4. Compare the verified core with the Python reference through generated cases and the conformance vectors.
5. Prove receipt chain rules for a simple append and verify function with explicit file IO assumptions.
6. Publish exact trust assumptions with every proof claim.

Until then, the project describes itself as proof-ready, not proven.
