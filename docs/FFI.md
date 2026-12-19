# C library API

Proof-Carrying Actions ships a small shared library for hosts that are not written in Rust. It provides the same pure decision path as the Rust `Policy` wrapper.

| Platform | Library | Archive |
| --- | --- | --- |
| Linux x86-64 | `libpca.so` | `pca-vX.Y.Z-linux-x86_64.tar.gz` |
| macOS | `libpca.dylib` | `pca-vX.Y.Z-macos.tar.gz` |
| Windows x86-64 | `pca.dll` | `pca-vX.Y.Z-windows-x86_64.zip` |

Each archive also contains the `pca` command-line binary and `pca.h`.

## Lifecycle

1. Load the library.
2. Call `pca_policy_new` once per policy. It validates the policy and returns an opaque `PcaPolicy *` handle.
3. Call `pca_policy_decide` for each action. Pass a context JSON string, or `NULL` for an empty context.
4. Check the return status. `0` means success. `1` means an error.
5. Free each returned decision string with `pca_string_free` and the policy handle with `pca_policy_free`.

A policy handle is immutable after creation and is safe to share across threads. The decision path does no network IO, file IO, clock reads or key loads.

## Errors

On error, the output pointer is set to `NULL` and the function returns `1`. Call `pca_last_error()` on the same thread for a message. The returned pointer is valid until the next PCA call on that thread. It points to an empty string when no error is set. Do not free it.

## Functions

```c
const char *pca_version(void);
const char *pca_last_error(void);

int32_t pca_policy_new(const char *policy_json, PcaPolicy **out_policy);
int32_t pca_policy_decide(const PcaPolicy *policy,
                          const char *action_json,
                          const char *context_json,
                          char **out_decision_json);

void pca_policy_free(PcaPolicy *policy);
void pca_string_free(char *text);
```

All JSON inputs must be valid UTF-8 and NUL-terminated. The output string is compact canonical JSON with schema `pca.decision.v1`. Invalid input, unknown fields, unsupported numbers and policy errors all fail closed with status `1`.

Null pointers to handles or options are rejected, except that `context_json` may be `NULL`. Free functions ignore `NULL`.

## Python example with ctypes

```python
import ctypes
import json

lib = ctypes.CDLL("./libpca.so")
lib.pca_policy_new.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
lib.pca_policy_decide.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_void_p),
]
lib.pca_policy_decide.restype = ctypes.c_int32
lib.pca_policy_free.argtypes = [ctypes.c_void_p]
lib.pca_string_free.argtypes = [ctypes.c_void_p]

policy = ctypes.c_void_p()
if lib.pca_policy_new(open("examples/policy.json", "rb").read(), ctypes.byref(policy)) != 0:
    raise RuntimeError("policy failed")

out = ctypes.c_void_p()
action = json.dumps({"schema": "pca.action.v1", "kind": "file.read", "target": "/workspace/a.txt"}).encode()
if lib.pca_policy_decide(policy, action, None, ctypes.byref(out)) != 0:
    raise RuntimeError("decision failed")

decision = json.loads(ctypes.string_at(out))
lib.pca_string_free(out)
lib.pca_policy_free(policy)
print(decision["effect"])
```

`tests/test_ffi.py` contains the full runnable test suite, including threaded calls and error paths.

## C example

```c
#include "pca.h"
#include <stdio.h>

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

Build and run the full example on Linux:

```sh
cargo build --release
cc -Iinclude examples/c_host.c -Ltarget/release -lpca -Wl,-rpath,"$PWD/target/release" -o c_host
./c_host
```

On macOS use `-lpca` and the dylib in `target/release`; on Windows link against `pca.lib` or load `pca.dll` dynamically.

## Swift and other C interop hosts

Swift can import `pca.h` through a bridging header or module map. C++, Go and other languages with C interop can use the header directly. For Go, call through cgo and copy decision JSON into a Go string before calling `pca_string_free`.

## Approvals and ledgers

The C API covers policy decisions. Signed approvals and ledger helpers are available through the CLI and the Rust crate. A host that gets an `ask` decision must verify a signed approval with its own key storage and replay protection before it runs the action. See [INTEGRATION.md](INTEGRATION.md).
