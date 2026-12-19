# Lean 4 model of the decision core

This directory contains a machine-checked Lean 4 model of the pure Proof-Carrying Actions decision core. It covers obligations P1 to P7 in [../PROOF_OBLIGATIONS.md](../PROOF_OBLIGATIONS.md), plus a separate ledger model for obligation P8.

It was checked with Lean 4.37.1 on Linux x86-64. No Mathlib or other dependency is needed. The same model is shared by the Rust, Python and JavaScript implementations through the specification and conformance vectors.

## Check it

```sh
LEAN_BIN=/path/to/lean formal/lean/check.sh
```

`check.sh` compiles `Model.lean` and checks `Proofs.lean`, then compiles `Ledger.lean` and checks `LedgerProofs.lean`. If `lean` is on PATH, `LEAN_BIN` can be omitted:

```sh
formal/lean/check.sh
```

The Lean 4.37.1 Linux x86-64 release is available from the Lean GitHub releases page. The toolchain itself is not committed to this repository.

## What is modeled

`Model.lean` defines:

- v1 JSON values: null, boolean, integer, string, array and object fields
- field lookup by dotted path, including the extra `context` root key
- every v1 condition operator, strict equality, missing-field behavior and nested `not`
- all rule matching, effect precedence and default effect
- sorted rule ids, winner selection by smallest id, and reason provenance
- structural digests and the `approval_request` binding for `ask`

The model starts after parsing and validation. Values are assumed to be valid and in canonical form, so object field lists are already sorted by key. This is why structural equality matches the specification's equal-key-set rule. String ordering in the model uses Lean's `String` order; the generated comparison cases use ASCII ids.

## Theorems mapped to obligations

All theorem names are in `Proofs.lean` inside namespace `Pca`.

| Obligation | Theorems |
| --- | --- |
| P1 Total decision | `p1_total`, `p1_unique` |
| P2 Determinism and binding | `p2_determinism`, `p2_extensional` |
| P3 Rule-order invariance | `p3_rule_order_invariance` |
| P4 Precedence | `p4_deny_of_any`, `p4_ask_of_any`, `p4_allow_of_any`, `p4_default_of_empty`, `p4_precedence` |
| P5 Rule provenance | `p5_matched_rules_exact`, `p5_matched_rules_mem`, `p5_matched_rules_sorted`, `p5_matched_rules_nodup`, `p5_empty`, `p5_winning_rule` |
| P6 Type safety | `p6_not_inverts`, `p6_bool_int_distinct`, `p6_int_bool_distinct`, `p6_exists_null_present`, `p6_missing_ops`, `p6_missing_not_of_fails`, `p6_numeric_rejects_non_int` |
| P7 Approval binding | `p7_ask_binding`, `p7_non_ask`, `p7_binding_injective` |

## Ledger model (P8)

`Ledger.lean` and `LedgerProofs.lean` model receipts, sequence numbers, previous-hash links, receipt hashes and the append guard. The receipt hash is an inductive constructor that stores `(seq, prev, decision)` structurally, so the model assumes collision resistance for real SHA-256.

| Obligation | Theorems |
| --- | --- |
| P8 Valid chain construction | `verify_build`, `verifyFrom_buildFrom` |
| P8 Append extends a valid chain | `append_extends_build` |
| P8 Append refuses an invalid chain | `append_refuses_invalid` |
| P8 Changed field is rejected | `verify_rejects_changed_decision`, `verify_rejects_changed_seq`, `verify_rejects_changed_prev`, `verify_rejects_changed_hash` |

## Compare with the Python reference

`compare_with_python.py` generates deterministic random policies, actions and contexts, computes the expected decision with `pca.engine.decide`, writes Lean `#guard` checks for `effect`, `rule`, `reason` and `matched_rules`, and runs Lean with the model:

```sh
LEAN_BIN=/path/to/lean python3 formal/lean/compare_with_python.py --cases 80
```

Current result: 80 generated cases match the Python reference. Use `--cases` and `--seed` to generate more or different cases.

The comparison covers decision semantics. Digests are checked separately by the conformance vectors and by the Rust, Python and JavaScript test suites; the Lean model treats digests structurally, not as SHA-256 outputs.

## Trust boundary

The Lean proofs cover the pure decision function over the typed model. They do not prove the whole runtime system. The following remain trusted or outside the model:

- **Runtime and kernel:** the Lean kernel and compiler, Lean 4.37.1, the operating system, hardware and the proof-checking process. A soundness bug in the kernel or runtime would invalidate the check.
- **Parser and validation:** JSON decoding, schema validation, Unicode handling and rejection of invalid inputs happen before the model. The model assumes valid, already-parsed policies, actions and contexts.
- **Canonical encoding and hashing:** canonical JSON encoding, key sorting and SHA-256 are not modeled. Digests are represented by an injective `Digest` data type. The binding theorem proves the structural rule; actual collision resistance of SHA-256 is a cryptographic assumption.
- **Object key order:** values are assumed to be in canonical form before entering the model. Normalization of object key order is part of the trusted adapter and encoder boundary.
- **File IO, CLI, serve loop, signatures and real hashing:** reading files, writing receipts, signing records, running the JSON-lines interface and the SHA-256 implementation are outside the models. The ledger model proves the receipt-chain structure and single-field tamper rejection under a structural hash abstraction. Cross-language conformance P9 is covered by tests and vectors.
- **Host behavior:** the adapter that builds the action and trusted context, the caller that obeys the decision, key management, wall-clock time and human approval are outside the model.

The model proves the decision logic itself. It does not claim that the Rust crate, Python package, JavaScript implementation, CLI, file system or host deployment are verified end to end.
