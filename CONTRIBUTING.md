# Contributing to Proof-Carrying Actions

Thanks for helping. This project aims to stay small, portable and honest about what it proves.

## Ways to help

- Add or improve conformance vectors in `spec/conformance/vectors.json`.
- Improve one of the existing implementations or add another language.
- Build adapters that turn tool calls into PCA actions.
- Improve the specification, examples or documentation.
- Work on proof obligations in `formal/`.
- Report security issues privately as described in `SECURITY.md`.

## Development rules

- Keep the v1 format independent of any one product, operating system or language.
- Do not add third-party runtime dependencies to the Python or JavaScript implementations unless discussed in an issue first.
- Update the spec when behavior changes.
- Add tests for every new operator, validation rule or decision path.
- Keep denials deterministic and fail closed on invalid input.
- Do not claim a formal proof unless a proof exists and its assumptions are documented.

## Pull requests

1. Open an issue first for large changes.
2. Keep changes focused. One feature or fix per pull request.
3. Run the checks:

```sh
python3 -m compileall -q pca tests
python3 -m unittest discover -s tests -v

cd implementations/javascript
node --test
```

4. Update `spec/v1.md` and `spec/conformance/vectors.json` when behavior changes.
5. Explain what changed and what was tested.

## Compatibility

Version 1 schemas are stable. Incompatible changes require a new schema version such as `pca.policy.v2`.

## Conduct

Be direct, kind and technical. Disagree with ideas without attacking people. Do not post private information in issues, pull requests or logs.
