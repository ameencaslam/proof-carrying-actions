# Formal Verification Work

See [PROOF_OBLIGATIONS.md](PROOF_OBLIGATIONS.md) for the properties a verified core must establish and for the current trust boundary.

Current status:

- A Lean 4 model of the pure decision core is checked for obligations P1 to P7. See [lean/README.md](lean/README.md).
- The model assumes parsed and canonicalized values. JSON parsing, validation, canonical encoding, SHA-256, file IO, the ledger and CLI remain outside the proof and are listed in the trust-boundary note.
- A Lean ledger model in `lean/Ledger.lean` and `lean/LedgerProofs.lean` covers obligation P8 under a structural hash abstraction.
- Obligation P9 is covered by tests and conformance vectors.
- The full system is not proven end to end.

Run the Lean check with:

```sh
formal/lean/check.sh
```

See `lean/README.md` for the Lean version, theorem names and the generated-case comparison with the Python reference.

Contribute models, proofs, counterexamples or additional comparison cases through GitHub issues and pull requests.
