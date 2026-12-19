# Changelog

## 1.0.0

- Added the primary Rust crate and CLI in the repository root. It provides the pure decision engine, strict validation, canonical JSON, SHA-256 digests, hash-chained receipts and Ed25519 signed checkpoints and approvals.
- Added signed-record helpers and CLI commands in Rust, Python and JavaScript.
- Added `spec/conformance/signed-vectors.json` with fixed canonical signature inputs and deterministic Ed25519 signatures.
- Updated the Python and JavaScript reference implementations to version 1.0.0.
- Added Rust integration tests for the specification, examples, validation, ledgers, signatures and CLI.
- Updated CI to run Rust, Python and JavaScript tests on Linux, macOS and Windows.
- Updated documentation for the Rust-first layout, performance measurements and trust boundaries.

## 0.1.0

- Initial Python reference implementation, JavaScript implementation, Lean model for P1 to P7, spec and conformance vectors.
