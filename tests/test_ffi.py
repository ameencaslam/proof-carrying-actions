import ctypes
import json
import os
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def library_path():
    explicit = os.environ.get("PCA_LIB")
    if explicit:
        return explicit
    candidates = [
        os.path.join(ROOT, "target", "release", "libpca.so"),
        os.path.join(ROOT, "target", "release", "libpca.dylib"),
        os.path.join(ROOT, "target", "release", "pca.dll"),
        os.path.join(ROOT, "target", "debug", "libpca.so"),
        os.path.join(ROOT, "target", "debug", "libpca.dylib"),
        os.path.join(ROOT, "target", "debug", "pca.dll"),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return None


LIB = library_path()
lib = None
if LIB is not None:
    lib = ctypes.CDLL(LIB)
    lib.pca_version.restype = ctypes.c_char_p
    lib.pca_last_error.restype = ctypes.c_char_p
    lib.pca_policy_new.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.pca_policy_new.restype = ctypes.c_int32
    lib.pca_policy_decide.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.pca_policy_decide.restype = ctypes.c_int32
    lib.pca_policy_free.argtypes = [ctypes.c_void_p]
    lib.pca_policy_free.restype = None
    lib.pca_string_free.argtypes = [ctypes.c_void_p]
    lib.pca_string_free.restype = None


def read_example(name):
    with open(os.path.join(ROOT, "examples", name), encoding="utf-8") as handle:
        return handle.read()


@unittest.skipUnless(LIB is not None, "build the C library first (cargo build --release)")
class FfiTests(unittest.TestCase):
    def setUp(self):
        self.policy = ctypes.c_void_p()
        status = lib.pca_policy_new(
            read_example("policy.json").encode("utf-8"), ctypes.byref(self.policy)
        )
        self.assertEqual(status, 0, lib.pca_last_error().decode("utf-8"))

    def tearDown(self):
        lib.pca_policy_free(self.policy)

    def decide(self, action, context=None):
        out = ctypes.c_void_p()
        status = lib.pca_policy_decide(
            self.policy,
            json.dumps(action).encode("utf-8"),
            None if context is None else json.dumps(context).encode("utf-8"),
            ctypes.byref(out),
        )
        if status != 0:
            self.fail(lib.pca_last_error().decode("utf-8"))
        try:
            return json.loads(ctypes.string_at(out).decode("utf-8"))
        finally:
            lib.pca_string_free(out)

    def test_version(self):
        self.assertEqual(lib.pca_version().decode("utf-8"), "1.2.0")

    def test_decisions_and_nested_decoding(self):
        context = json.loads(read_example("context_dev.json"))
        cases = [
            ("action_allow.json", "allow"),
            ("action_ask.json", "ask"),
            ("action_deny.json", "deny"),
        ]
        for filename, effect in cases:
            action = json.loads(read_example(filename))
            decision = self.decide(action, context)
            self.assertEqual(decision["schema"], "pca.decision.v1")
            self.assertEqual(decision["effect"], effect)
        self.assertEqual(self.decide(json.loads(read_example("action_allow.json")))["effect"], "allow")

    def test_errors_are_clear(self):
        handle = ctypes.c_void_p()
        status = lib.pca_policy_new(b'{"schema":"pca.policy.v0"}', ctypes.byref(handle))
        self.assertEqual(status, 1)
        self.assertIsNone(handle.value)
        self.assertIn(b"invalid policy", lib.pca_last_error())

        out = ctypes.c_void_p()
        status = lib.pca_policy_decide(self.policy, b"{", None, ctypes.byref(out))
        self.assertEqual(status, 1)
        self.assertIsNone(out.value)
        self.assertIn(b"invalid action JSON", lib.pca_last_error())

        self.assertEqual(lib.pca_policy_decide(None, b"{}", None, ctypes.byref(out)), 1)
        self.assertIn(b"policy is null", lib.pca_last_error())

    def test_threaded_use(self):
        context = json.loads(read_example("context_dev.json"))
        action = json.loads(read_example("action_allow.json"))
        errors = []

        def worker():
            try:
                for _ in range(50):
                    if self.decide(action, context)["effect"] != "allow":
                        errors.append("wrong effect")
            except Exception as exc:
                errors.append(str(exc))

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])

    def test_null_frees_are_safe(self):
        lib.pca_policy_free(None)
        lib.pca_string_free(None)


if __name__ == "__main__":
    unittest.main()
