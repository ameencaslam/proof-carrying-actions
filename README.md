# Proof-Carrying Actions

A portable, proof-ready decision gate for AI agent actions.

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
 optional hash-chained receipt log
```

## Status

- **Version:** 0.1.0 reference implementation.
- **Runtimes:** Python 3.9 or newer with the standard library, and an independent Node.js 20 or newer implementation with no dependencies.
- **Conformance:** both implementations pass the same 44 decision vectors and 4 canonical JSON digest samples. Their full decisions, including digests, match for every vector.
- **Formal proof:** a Lean 4 model checks obligations P1 to P7 for the pure decision core over parsed, canonicalized values. The full system is not proven. See [formal/lean/README.md](formal/lean/README.md) and [formal/PROOF_OBLIGATIONS.md](formal/PROOF_OBLIGATIONS.md).

The name "Proof-Carrying Actions" describes the design: decisions bind to content digests, receipts form a hash chain, and the core is small enough to prove. The current release has a machine-checked Lean model of the pure decision core for P1 to P7. It does not claim a proof of the full system.

## Why this exists

Agent safety rules tend to live inside one product, in one language, with one operating system's path and shell rules. The same policy idea is then rebuilt in another agent, and the copies drift.

PCA puts the decision model in one small, versioned, cross-platform layer:

- **Generic action model.** Any tool call can be represented as a `kind` plus `target`, `attributes`, and `metadata`.
- **Generic host context.** Trusted facts such as environment, actor role or approval state come from the host, not from the model.
- **Declarative policy.** Rules are data. They can be audited, tested and versioned.
- **Deterministic precedence.** All rules are evaluated. `deny` beats `ask`, `ask` beats `allow`, and the policy default applies when no rule matches.
- **Portable conformance.** The same vectors can be run by any language implementation.

## Quick start

Run from the repository root:

```sh
# Validate a policy
python3 -m pca validate --policy examples/policy.json

# Decide one action
python3 -m pca check \
  --policy examples/policy.json \
  --action examples/action_deny.json \
  --context examples/context_dev.json

# Read JSON-lines requests from stdin and write JSON-lines decisions
python3 -m pca serve --policy examples/policy.json < examples/requests.jsonl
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

### JavaScript implementation

```sh
cd implementations/javascript
node --test
node bin/pca.js check \
  --policy ../../examples/policy.json \
  --action ../../examples/action_deny.json \
  --context ../../examples/context_dev.json
```

See [implementations/javascript/README.md](implementations/javascript/README.md) for CLI usage and limits.

### Optional install

```sh
python3 -m pip install .
pca --help
```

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

The adapter reads trusted host context only from `--context`, rejects unknown tools and extra arguments, and lives outside the `pca` package. The core package has no MCP dependency.

## Receipt ledger

Pass `--ledger path.jsonl` to `check` or `serve` to append a receipt for every decision. Receipts are linked with SHA-256 hashes and include the sequence number and previous hash.

```sh
python3 -m pca serve --policy examples/policy.json --ledger decisions.jsonl < examples/requests.jsonl
python3 -m pca verify-ledger --ledger decisions.jsonl
```

The ledger is **tamper-evident**, not tamper-proof. It detects edited records, broken links or extra lines. An attacker who can rewrite the whole file can also rebuild the whole chain. Use an external anchor or signatures if you need stronger guarantees.

Host-side helpers for signed checkpoints and signed approval records are in [`pca/signed.py`](pca/signed.py). They build canonical bodies, sign and verify envelopes, check ledger heads against pinned checkpoint state, and verify approvals against a freshly recomputed `ask` decision. Keys, time, authorization, key rotation and replay state stay with the host. See [spec/signed-receipts.md](spec/signed-receipts.md) for the full design and attack cases.

## Design guarantees in v0.1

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

- The Lean model proves P1 to P7 for the pure decision core over parsed values. The Python and JavaScript implementations, parser, canonical encoder, SHA-256, ledger, CLI and host are not covered by that proof. Bugs may still exist.
- The adapter and host are trusted. PCA cannot stop a caller from lying in the action or context it supplies.
- The policy is only as good as its rules. A permissive policy can allow unsafe actions.
- Python, the JSON parser, SHA-256, the file system and the operating system are trusted.
- Key management, authentication, authorization, clock reads and replay storage remain host responsibilities. The signed checkpoint and approval helpers in `pca/signed.py` are host-side library helpers. CLI verification tooling and key-management features are not included yet.
- The Ed25519 helper in `pca/ed25519.py` is a pure-Python reference implementation with RFC 8032 test vectors. It is not constant-time and is not a hardened production cryptography library. Use a vetted cryptography library for keys that protect real assets.
- The ledger is append-only by convention. v0.1 assumes one writer per ledger file and does not lock the file.
- No regular expressions. This avoids dialect differences that break cross-language determinism.
- No network service. Use the JSON-lines `serve` command or call the Python API directly.
- This is a reference implementation, not a production security boundary.

See [SECURITY.md](SECURITY.md) for reporting bugs.

## Repository layout

```text
pca/                     Reference Python package and CLI
implementations/         Independent implementations in other languages
spec/v1.md               Normative version 1 specification
spec/conformance/        Portable test vectors
formal/                  Proof obligations, Lean model and trust-boundary notes
examples/                Starter policy, actions, contexts, requests and adapter example
tests/                   Python unit, CLI, ledger and conformance tests
```

## Development

```sh
python3 -m compileall -q pca tests
python3 -m unittest discover -s tests -v

cd implementations/javascript
node --test
```

There are no third-party runtime dependencies. CI runs both suites on Linux, macOS and Windows with multiple runtime versions.

To check the Lean model, install Lean 4.37.1 and run:

```sh
LEAN_BIN=/path/to/lean formal/lean/check.sh
LEAN_BIN=/path/to/lean python3 formal/lean/compare_with_python.py --cases 80
```

See [formal/lean/README.md](formal/lean/README.md).

## Contributing

Ideas, policy examples, adapters, independent implementations and proof work are welcome. Open an issue first for large changes. See [CONTRIBUTING.md](CONTRIBUTING.md).

Useful starting points:

- Add an implementation in Rust, Go or another language and run `spec/conformance/vectors.json`.
- Create adapters for agent tool calls, MCP tools, CI systems or desktop automation.
- Review the Lean model and trust-boundary note in [formal/lean/README.md](formal/lean/README.md), or extend the generated-case comparison.
- Review and refine the signed receipts and approval binding design in [spec/signed-receipts.md](spec/signed-receipts.md), or implement the host-side helpers described there.

## License

Apache-2.0. See [LICENSE](LICENSE).
