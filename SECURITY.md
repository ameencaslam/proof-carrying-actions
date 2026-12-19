# Security

Proof-Carrying Actions decides whether an action should be allowed, denied or approved. Bugs in a decision gate can become security bugs.

## Reporting

- For vulnerabilities, use GitHub private vulnerability reporting or open a security advisory in this repository.
- Do not include working exploit code or sensitive personal data in a public issue.
- For normal correctness bugs and specification gaps, open a regular issue.

## Scope and trust assumptions

Version 1.1.1 is a reference implementation and makes no production security guarantee.

The decision core trusts:

- The adapter that builds actions and host context.
- The policy author.
- The Python runtime or another runtime that runs the engine.
- The JSON parser, SHA-256 implementation, file system and operating system.
- The caller that follows the decision.

Known limits:

- No formal proof yet.
- No signing or authentication.
- The receipt ledger is tamper-evident, not tamper-proof. Whole-file truncation or a full rebuild is not detected without an external anchor.
- The ledger writer is assumed single-process. File locking is not implemented.
- `default: allow` is permitted by the format and can be unsafe.
- The policy language has no regular expressions and no unit or rate limits.

## Good practice for integrators

- Start with `default: deny`.
- Build context from trusted host state, never from model output.
- Treat `ask` as needing a real human decision before execution.
- Verify ledger anchors outside the same trust boundary.
- Keep policy files under version control and review changes.
- Run the conformance suite and your own tests after upgrades.
