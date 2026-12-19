# Host integration guide

This guide shows how a host application or desktop agent can use Proof-Carrying Actions (PCA) as its action gate. The same steps apply to a desktop automation app, a coding agent, a browser agent or a background worker.

## 1. Put the gate before execution

PCA decides what should happen. The host must enforce the result before it touches the real tool.

```text
model or planner
      |
      v
adapter: build a pca.action.v1 object from the requested tool call
      |
      v
gate: policy.decide(action, trusted_context)
      |
      +-- allow --> execute the tool
      +-- ask   --> verify a signed approval, then execute
      +-- deny  --> stop and return the reason to the agent
      +-- error --> stop and fail closed
```

A decision is data. A host that ignores it has not integrated the gate. Any error while loading the policy, validating the action or writing a required receipt should block the action.

## 2. Map the host tool calls to actions

An action has a small required part and optional fields:

```json
{
  "schema": "pca.action.v1",
  "id": "act-001",
  "kind": "file.read",
  "target": "/workspace/notes.txt",
  "attributes": {"encoding": "utf-8"},
  "metadata": {"thread": "main"}
}
```

Use `kind` for the tool family and `target` for the main object. Put structured tool arguments in `attributes` and non-security labels in `metadata`.

Example mapping for a desktop or computer-use agent:

| Host tool call | `kind` | `target` | `attributes` |
| --- | --- | --- | --- |
| Run a shell command | `shell.exec` | `shell` | `command`, `cwd` |
| Read a file | `file.read` | path | `encoding` |
| Write a file | `file.write` | path | `bytes`, `overwrite` |
| Delete a file | `file.delete` | path | `recursive` |
| Move or click the pointer | `desktop.input` | window or screen | `action`, `x`, `y` |
| Take a screenshot or inspect the UI | `desktop.inspect` | window or screen | `scope` |
| Start a process | `process.spawn` | executable | `args`, `cwd` |
| Make a network call | `network.request` | URL | `method`, `host` |

Keep the mapping in one adapter file per host. The core does not know about any host's tool protocol.

## 3. Build context from trusted host state

Context is supplied by the host. It must never come from the model output or from the same untrusted payload that supplied the action.

Good context values:

- `environment`: `development`, `staging` or `production`
- `actor_role`: the signed-in user or agent role
- `workspace`: the resolved workspace root
- `approval_mode`: host policy mode
- `host`: operating system or application label

A model can claim that it is in development. The host must fill `context.environment` from its own configuration.

## 4. Embed the Rust crate

Add the repository as a path or git dependency while the crate is not published to crates.io:

```toml
[dependencies]
proof-carrying-actions = { git = "https://github.com/ameencaslam/proof-carrying-actions", tag = "v1.2.0" }
serde_json = "1"
```

Load the policy once and reuse the validated wrapper on the hot path:

```rust
use pca::Policy;
use serde_json::Value;

let policy = Policy::new(policy_value)?;

let decision = policy.decide(&action, Some(&trusted_context))?;
match decision["effect"].as_str() {
    Some("allow") => run_tool(&action)?,
    Some("ask") => request_approval(&decision["approval_request"])?,
    _ => return Err("blocked by policy".into()),
}
```

`Policy::new` validates the policy once. `Policy::decide` validates each action and context and returns the decision object. The free function `pca::decide` is available for one-shot checks.

The pure decision path does no network IO, no clock reads, no key loads and no file writes. It is safe to call from a worker thread. See [examples/rust_host.rs](../examples/rust_host.rs) for a runnable example.

## 5. Call the C library from another language

A native host written in C, C++, Swift, Go, Python or another language can load the shared library and call PCA in its own process. The library is `libpca.so` on Linux, `libpca.dylib` on macOS and `pca.dll` on Windows. The header is `include/pca.h`.

```c
#include "pca.h"

PcaPolicy *policy = NULL;
if (pca_policy_new(policy_json, &policy) != 0) {
    fprintf(stderr, "%s\n", pca_last_error());
    return 1;
}

char *decision = NULL;
if (pca_policy_decide(policy, action_json, context_json, &decision) != 0) {
    fprintf(stderr, "%s\n", pca_last_error());
    pca_policy_free(policy);
    return 1;
}

puts(decision);
pca_string_free(decision);
pca_policy_free(policy);
```

Create the policy handle once and reuse it. The handle is safe to share across threads. Each thread keeps its own last error message. See [FFI.md](FFI.md) for the API contract and Python example.

## 6. Use JSON lines from another language

A host that is not written in Rust can run one long-lived process:

```sh
pca serve --policy policy.json --ledger decisions.jsonl
```

Write one JSON request per line to standard input:

```json
{"schema":"pca.request.v1","action":{"schema":"pca.action.v1","kind":"shell.exec","target":"shell","attributes":{"command":"git status"}},"context":{"environment":"development"}}
```

Read one compact JSON line per request from standard output. A decision has `schema: "pca.decision.v1"`. A bad request returns `schema: "pca.error.v1"` with an `error` string and the process keeps running. Blank lines are ignored.

Keep the process alive. Starting one process per action adds startup cost, while the serve loop avoids repeated policy validation and process startup.

## 7. Approvals for `ask` decisions

When the effect is `ask`, the decision includes `approval_request`, a digest that binds the action, context and policy.

1. Show the human the action and the request digest.
2. The approving host signs an approval record for that request with an approver key.
3. Before running the action, call `verify_approval_for_decision` with the same policy, action, context, trusted key map and current time.
4. Use the `authorize` callback to check that the approver key is allowed for this action and environment.
5. For single-use approvals, atomically consume the approval ID in host storage after verification and before running the action. A check followed by a later write is racy.

The helpers take explicit time and keys. Key storage, clock reads, authorization lists and replay storage belong to the host. Do not accept an approval for a different action, context or policy, and do not treat a reusable approval as single-use.

See [spec/signed-receipts.md](../spec/signed-receipts.md) for the record formats and rejection rules.

## 8. Receipts and signed checkpoints

Pass `--ledger decisions.jsonl` to `check` or `serve` to write a hash-chained receipt for each decision. `append_receipt` in Rust writes and verifies the chain.

A ledger detects edits and broken links. It does not stop someone from rewriting the whole file. Sign checkpoints with a trusted key and pin the latest verified `{seq, head}` in host state:

```sh
pca sign-checkpoint --ledger decisions.jsonl --ledger-id local-agent \
  --key-id ledger-key --seed-file ledger.seed
pca verify-checkpoints --ledger decisions.jsonl --ledger-id local-agent \
  --checkpoints checkpoints.json --keys trusted-keys.json --previous pinned.json
```

The ledger has one writer by convention. Hosts with several worker processes should serialize writes or keep one ledger per worker.

## 9. Starter policies

- [examples/policy.json](../examples/policy.json): small starter policy used by the tests and examples.
- [examples/policies/desktop-agent.json](../examples/policies/desktop-agent.json): conservative starting point for desktop agents. It denies destructive shell commands, denies secret reads and deletes, allows workspace reads and writes, and asks for shell, desktop input, process launch, deletion and network actions.

Adapt the workspace prefix and action kinds to your host. Test every rule with allow, ask and deny cases before shipping.

## 10. Deployment checklist

- [ ] Policy file is reviewed and validated in CI with `pca validate`.
- [ ] The host fills context from trusted state, never from model output.
- [ ] The gate runs before the tool has any effect.
- [ ] Any validation, policy or receipt error fails closed.
- [ ] `ask` decisions cannot run without a verified approval and an atomic consume step when single-use.
- [ ] Ledger writes succeed before the action is reported as allowed, or the action is blocked.
- [ ] Keys are kept outside the policy and action payloads. Long-lived keys are managed carefully.
- [ ] Receipt logs rotate and checkpoints are pinned before old logs are pruned.
- [ ] The host enforces its own limits for timeouts, output size and tool permissions.

## 11. Performance notes

The Rust release binary is about 0.7 MB, and the shared library is also small. Passing the same policy through `Policy` or a C policy handle avoids repeated policy validation. The serve mode is meant for hosts that cannot load native code; native hosts should call the library directly.

On one Linux container, a one-shot CLI check took about 3 to 4 ms including process start, and `serve` mode took about 25 microseconds per decision over 1500 requests. Measure on the target hardware before setting latency budgets.

## Limits

PCA decides policy for actions that the adapter describes. It cannot stop a host from skipping the gate, forging context or executing a different action than the one it submitted. It does not sandbox tools, enforce operating system permissions or replace a host's own security checks. The Lean proof covers the pure decision core only. See [README.md](../README.md) and [formal/PROOF_OBLIGATIONS.md](../formal/PROOF_OBLIGATIONS.md).
