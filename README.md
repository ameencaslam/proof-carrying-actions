# Proof-Carrying Actions

A fast, portable decision gate for AI agent actions.

Proof-Carrying Actions (PCA) answers one question before an agent acts: **should this action be allowed, denied, or sent to a human for approval?**

It is not tied to one agent, one application, one operating system, or one programming language. An adapter turns an agent action into a small JSON object. A policy written in JSON decides the result. The result is deterministic and carries digests of the policy, action and context.

```text
agent action + host context
          |
          v
   adapter (your code)
          |
          v
   PCA decision gate  --->  allow / ask / deny
          |
          v
 optional hash-chained receipt log and signed checkpoints
```

## Status

- **Version:** 1.2.0.
- **Primary implementation:** a Rust crate and CLI in the repository root (`src/`). It uses a small dependency set (`serde_json`, `sha2` and `ed25519-dalek`) and builds a single small binary with no runtime service.
- **Reference implementations:** Python 3.9+ (standard library only) and Node.js 20+ (no dependencies) under `pca/` and `implementations/javascript/`.
- **Conformance:** Rust, Python and JavaScript pass the same 44 decision vectors, including full expected decisions with digests, 4 canonical JSON digest samples and the signed-record vectors.
- **Signed records:** signed checkpoints, signed approvals, ledger verification and their CLI commands are implemented in all three languages.
- **Host integration:** embed the Rust `Policy` wrapper, load the C library (`libpca`) from non-Rust hosts, or use the JSON-lines `serve` command. The starter policy is in `examples/policies/desktop-agent.json`. See [docs/INTEGRATION.md](docs/INTEGRATION.md) and [docs/FFI.md](docs/FFI.md).
- **Formal proof:** a Lean 4 model checks obligations P1 to P7 for the pure decision core over parsed, canonicalized values. The full system is not proven. Receipt-chain rules P8 and cross-language conformance P9 are covered by tests, vectors and the Lean ledger model. See [formal/lean/README.md](formal/lean/README.md) and [formal/PROOF_OBLIGATIONS.md](formal/PROOF_OBLIGATIONS.md).

The name "Proof-Carrying Actions" describes the design: decisions bind to content digests, receipts form a hash chain, signed checkpoints anchor the chain, and the decision core is small enough to model and prove. The current release does not claim a proof of the full system.

## Why this exists

Agent safety rules tend to live inside one product, in one language, with one operating system's path and shell rules. The same policy idea is then rebuilt in another agent, and the copies drift.

PCA puts the decision model in one small, versioned, cross-platform layer:

- **Generic action model.** Any tool call can be represented as a `kind` plus `target`, `attributes`, and `metadata`.
- **Generic host context.** Trusted facts such as environment, actor role or approval state come from the host, not from the model.
- **Declarative policy.** Rules are data. They can be audited, tested and versioned.
- **Deterministic precedence.** All rules are evaluated. `deny` beats `ask`, `ask` beats `allow`, and the policy default applies when no rule matches.
- **Portable conformance.** The same vectors can be run by any language implementation.

## Why Rust

Desktop and agent hosts need to check actions on a hot path. The Rust implementation gives them:

- A single small binary. On Linux x86-64 the stripped release binary is about 0.7 MB.
- Low per-call overhead and no garbage collector.
- A library API that can be embedded directly in a host instead of spawning a process.
- A native Ed25519 implementation from `ed25519-dalek` for signed checkpoints and approvals.

On one Linux container, a one-shot release CLI check took about 3 to 4 ms including process start. In `serve` mode, 1500 example decisions took about 25 microseconds each. These numbers are indicative measurements, not a guarantee on other hardware.

## Quick start

Build and run from the repository root:

```sh
cargo build --release

# Validate a policy
./target/release/pca validate --policy examples/policy.json

# Decide one action
./target/release/pca check \
  --policy examples/policy.json \
  --action examples/action_deny.json \
  --context examples/context_dev.json

# Read JSON-lines requests from stdin and write JSON-lines decisions
./target/release/pca serve --policy examples/policy.json < examples/requests.jsonl
```

A denied decision looks like this (digests shortened):

```json
{
  "schema": "pca.decision.v1",
  "effect": "deny",
  "reason": "destructive or host-disrupting shell command",
  "rule": "deny-destructive-shell",
  "matched_rules": ["ask-shell", "deny-destructive-shell"],
  "policy": {"name": "starter-policy", "digest": "sha256:553a..."},
  "action": {"digest": "sha256:6d53..."},
  "context": {"digest": "sha256:e7d4..."},
  "approval_request": null
}
```

An `ask` decision also returns an `approval_request` digest. It binds the action, context and policy together, so a human approval cannot silently apply to a different action.

### Rust library use

```rust
use pca::Policy;

let policy = Policy::new(policy)?;
let decision = policy.decide(&action, Some(&context))?;
let effect = decision["effect"].as_str().unwrap();
```

`Policy::new` validates the policy once and `Policy::decide` reuses it for each action. The free function `pca::decide` validates all inputs on every call. The pure decision path does no IO, reads no clock and loads no keys. See [docs/INTEGRATION.md](docs/INTEGRATION.md) and [examples/rust_host.rs](examples/rust_host.rs) for a host example.

### C library use

Non-Rust hosts can load `libpca` (or `pca.dll` on Windows) and call the C API from [include/pca.h](include/pca.h). Create a policy handle once, decide each action, and free the returned string and policy handle:

```c
PcaPolicy *policy = NULL;
pca_policy_new(policy_json, &policy);

char *decision = NULL;
if (pca_policy_decide(policy, action_json, context_json, &decision) != 0) {
    fprintf(stderr, "%s\n", pca_last_error());
}
printf("%s\n", decision);
pca_string_free(decision);
pca_policy_free(policy);
```

See [docs/FFI.md](docs/FFI.md), [examples/c_host.c](examples/c_host.c) and [tests/test_ffi.py](tests/test_ffi.py).

### Python and JavaScript implementations

```sh
# Python reference
python3 -m pca check \
  --policy examples/policy.json \
  --action examples/action_deny.json \
  --context examples/context_dev.json

# JavaScript implementation
cd implementations/javascript
node --test
node bin/pca.js check \
  --policy ../../examples/policy.json \
  --action ../../examples/action_deny.json \
  --context ../../examples/context_dev.json
```

## CLI commands

```text
pca version
pca check --policy FILE --action FILE [--context FILE] [--ledger FILE]
pca validate --policy FILE
pca serve --policy FILE [--ledger FILE]
pca verify-ledger --ledger FILE
pca public-key --seed-file FILE
pca sign-checkpoint --ledger FILE --ledger-id ID --key-id ID --seed-file FILE [--issued-at TIME] [--seq N]
pca verify-checkpoints --ledger FILE --ledger-id ID --checkpoints FILE --keys FILE [--previous FILE]
pca sign-approval --policy FILE --action FILE [--context FILE] --approval-id ID --approver-key-id ID --seed-file FILE --expires-at TIME [--granted-at TIME] [--reusable]
pca verify-approval --policy FILE --action FILE [--context FILE] --envelope FILE --keys FILE [--now TIME] [--skew SECONDS] [--consumed FILE]
```

Seed files contain 32 bytes as hex or `base64url:...`. They are for local tests and examples. Production hosts should keep signing keys outside command-line arguments and files passed by hand.

## Action and policy examples

An action is a generic description of what the agent wants to do:

```json
{
  "schema": "pca.action.v1",
  "id": "example-ask",
  "kind": "shell.exec",
  "target": "shell",
  "attributes": {"command": "git status"}
}
```

A policy is a list of rules:

```json
{
  "schema": "pca.policy.v1",
  "name": "starter-policy",
  "default": "deny",
  "rules": [
    {
      "id": "deny-destructive-shell",
      "match": {
        "kind": "shell.exec",
        "attributes.command": {
          "contains_any": ["rm -rf", "mkfs", "dd if="]
        }
      },
      "effect": "deny",
      "reason": "destructive or host-disrupting shell command"
    }
  ]
}
```

Rules can read action fields such as `kind`, `target` and `attributes.command`, and host context fields such as `context.environment`. The full rule language is in [spec/v1.md](spec/v1.md).

Supported condition operators:

`eq`, `ne`, `in`, `not_in`, `contains`, `not_contains`, `contains_any`, `contains_all`, `starts_with`, `ends_with`, `exists`, `gt`, `gte`, `lt`, `lte`, `not`.

Conditions in one rule are combined with AND. Multiple rules provide OR behavior. `not` inverts a nested condition.

## Adapter example

[`examples/adapters/mcp`](examples/adapters/mcp/README.md) contains a runnable adapter that turns MCP-style `tools/call` messages into PCA actions and decisions:

```sh
python3 examples/adapters/mcp/adapter.py \
  --policy examples/policy.json \
  --context examples/adapters/mcp/host_context.json \
  --input examples/adapters/mcp/calls.jsonl
```

The adapter reads trusted host context only from `--context`, rejects unknown tools and extra arguments, and lives outside the `pca` package. The core has no MCP dependency.

## Receipt ledger and signed records

Pass `--ledger path.jsonl` to `check` or `serve` to append a receipt for every decision. Receipts are linked with SHA-256 hashes and include the sequence number and previous hash.

```sh
./target/release/pca serve --policy examples/policy.json --ledger decisions.jsonl < examples/requests.jsonl
./target/release/pca verify-ledger --ledger decisions.jsonl
```

The ledger is **tamper-evident**, not tamper-proof. It detects edited records, broken links or extra lines. An attacker who can rewrite the whole file can also rebuild the whole chain. Signed checkpoints anchor the chain to a trusted key.

Host-side helpers for signed checkpoints and signed approval records live in `src/signed.rs` (Rust), `pca/signed.py` and `implementations/javascript/src/signed.js`. They build canonical bodies, sign and verify envelopes, check ledger heads against pinned checkpoint state, and verify approvals against a freshly recomputed `ask` decision. Keys, time, authorization, key rotation and replay state stay with the host. See [spec/signed-receipts.md](spec/signed-receipts.md) for the full design and attack cases.

## Design guarantees in v1.0

- The same valid policy, action and context always produce the same decision and digests.
- Rule list order does not change `effect`, `reason`, `rule` or `matched_rules`.
- If any matched rule says `deny`, the result is `deny`.
- If no rule says `deny` and any matched rule says `ask`, the result is `ask`.
- If only `allow` rules match, the result is `allow`.
- If no rule matches, the policy `default` applies.
- Boolean values and integers are distinct types. `true` does not equal `1`.
- Floating-point numbers are rejected in v1. This keeps canonical JSON stable across languages.
- Unknown fields and schema versions are rejected instead of silently ignored.

## Limits and non-guarantees

- The Lean model proves P1 to P7 for the pure decision core over parsed values. A separate Lean ledger model proves the P8 chain structure under a structural hash abstraction. The Rust, Python and JavaScript implementations, parser, canonical encoder, real SHA-256, CLI, signatures and host are not covered by those proofs. Bugs may still exist.
- The adapter and host are trusted. PCA cannot stop a caller from lying in the action or context it supplies.
- The policy is only as good as its rules. A permissive policy can allow unsafe actions.
- Key management, authentication, authorization, clock reads and replay storage remain host responsibilities. The signed helpers take explicit keys, time and caller-owned consumed/authorization hooks.
- Single-use approvals need an atomic consume operation in the host. Checking a set in memory and then running the action is racy.
- The Rust Ed25519 implementation uses `ed25519-dalek`. The Python Ed25519 helper is a pure-Python reference implementation with RFC 8032 test vectors; it is not constant-time. Use a vetted cryptography library for keys that protect real assets.
- The ledger is append-only by convention. v1 assumes one writer per ledger file and does not lock the file.
- Rust and JavaScript reject integers outside the safe integer range of their implementation and report a validation error instead of rounding. Python accepts arbitrary integers; all three agree in the safe range used by the conformance vectors.
- No network service. Use the JSON-lines `serve` command or call the Rust library directly.
- This is a reference implementation, not a production security boundary.

See [SECURITY.md](SECURITY.md) for reporting bugs.

## Repository layout

```text
Cargo.toml, src/        Primary Rust crate and CLI
docs/INTEGRATION.md     Host integration guide
implementations/        JavaScript implementation and language notes
pca/, pyproject.toml    Python reference package and CLI
spec/v1.md              Normative version 1 specification
spec/conformance/       Portable decision, canonical and signed-record vectors
formal/                 Proof obligations, Lean models and trust-boundary notes
examples/               Policies, actions, contexts, requests, host and adapter examples
scripts/                Cross-language conformance checks
tests/                  Python tests and Rust integration tests
```

## Development

```sh
# Rust
cargo test
cargo build --release

# Python
python3 -m compileall -q pca tests
python3 -m unittest discover -s tests -v

# JavaScript
cd implementations/javascript
node --test
```

CI runs all three suites on Linux, macOS and Windows. To check the Lean model, install Lean 4.37.1 and run:

```sh
LEAN_BIN=/path/to/lean formal/lean/check.sh
LEAN_BIN=/path/to/lean python3 formal/lean/compare_with_python.py --cases 80
```

See [formal/lean/README.md](formal/lean/README.md) for details.

## Contributing

Ideas, policy examples, adapters, independent implementations and proof work are welcome. Open an issue first for large changes. See [CONTRIBUTING.md](CONTRIBUTING.md).

Useful starting points:

- Create adapters for agent tool calls, MCP tools, desktop automation and host gates.
- Review the Lean model and trust-boundary note in [formal/lean/README.md](formal/lean/README.md), or extend the generated-case comparison.
- Review and refine the signed receipts and approval binding design in [spec/signed-receipts.md](spec/signed-receipts.md).
- Add more negative and edge-case conformance vectors.

## License

Apache-2.0. See [LICENSE](LICENSE).
