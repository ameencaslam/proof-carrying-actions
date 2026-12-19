# Proof-Carrying Actions: JavaScript implementation

A second implementation of the version 1 specification. It uses only Node.js built-in modules and has no dependencies.

Requirements: Node.js 20 or newer.

## Run the tests

From this directory:

```sh
node --test
```

The suite includes the portable vectors in `../../spec/conformance/vectors.json`, canonical JSON digest samples, policy validation, ledger checks and CLI tests.

## CLI

```sh
node bin/pca.js validate --policy ../../examples/policy.json
node bin/pca.js check \
  --policy ../../examples/policy.json \
  --action ../../examples/action_deny.json \
  --context ../../examples/context_dev.json
node bin/pca.js serve --policy ../../examples/policy.json < ../../examples/requests.jsonl
node bin/pca.js verify-ledger --ledger decisions.jsonl

# Signed records
node bin/pca.js public-key --seed-file seed.txt
node bin/pca.js sign-checkpoint --ledger decisions.jsonl --ledger-id demo --key-id key-a --seed-file seed.txt
node bin/pca.js verify-checkpoints --ledger decisions.jsonl --ledger-id demo --checkpoints checkpoints.json --keys keys.json
node bin/pca.js verify-approval --policy ../../examples/policy.json --action ../../examples/action_ask.json --context ../../examples/context_dev.json --envelope approval.json --keys keys.json
```

## Limits

- Version 1 integers must fit in JavaScript's safe integer range. Larger integers are rejected instead of being rounded silently.
- As with the Python implementation, version 1 rejects floating-point numbers.
- The adapter, policy and host context remain trusted inputs.

## Library use

```js
const { decide } = require("./src/engine");

const decision = decide(policy, action, context);
console.log(decision.effect);
```
