# Implementations

The version 1 specification is language neutral. Each implementation passes the same conformance suite.

| Language | Location | Requirements | CLI |
| --- | --- | --- | --- |
| Python | repository root (`pca/`) | Python 3.9+, standard library | `python3 -m pca` |
| JavaScript | `implementations/javascript/` | Node.js 20+ | `node implementations/javascript/bin/pca.js` |

To add another implementation:

1. Follow `spec/v1.md`.
2. Pass every vector in `spec/conformance/vectors.json`.
3. Match every canonical JSON sample and digest in that file.
4. Add a README with run, test and limit notes.
5. Add tests to CI.
