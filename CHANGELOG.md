# Changelog

## 1.2.0

- Added a stable C ABI shared library (`libpca`) for non-Rust hosts, with `include/pca.h`, a C host example and Python ctypes tests.
- Policy handles are validated once and can be shared across threads. Each thread keeps its own error message.
- Release archives now include the C library and header alongside the `pca` binary.

## 1.1.1

- Added `--version` and `-V` support to the Rust, Python and JavaScript CLIs, alongside the existing `version` command.
- Added CLI help text for `-h`/`--help` and `-V`/`--version` in the Rust CLI.

## 1.1.0

- Added reusable validated `Policy` wrapper for Rust hosts and used it in `check` and `serve` paths.
- Added a host integration guide, a runnable Rust host example, a desktop-agent starter policy and a tag-driven release workflow that publishes binaries and checksums.
- Added a Lean ledger model and proofs for receipt-chain obligations P8, and a CI job that checks the Lean model and generated comparison cases.
- Added deterministic cross-language conformance checks covering Rust, Python and JavaScript.
- Fixed ledger appends when an existing valid ledger has no trailing newline.
- Fixed Python policy validation of rule ids and field paths with trailing newline characters.
- Tightened signed approval clock-skew validation across all implementations: finite values only, capped at one day.
- Added regression tests for the new fixes and features.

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
