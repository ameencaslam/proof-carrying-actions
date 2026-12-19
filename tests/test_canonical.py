import hashlib
import unittest

from pca.canonical import CanonicalError, canonical_bytes, digest


class CanonicalTests(unittest.TestCase):
    def test_key_order_is_ignored(self):
        left = {"b": 1, "a": [True, None, "x"]}
        right = {"a": [True, None, "x"], "b": 1}
        self.assertEqual(canonical_bytes(left), b'{"a":[true,null,"x"],"b":1}')
        self.assertEqual(canonical_bytes(left), canonical_bytes(right))
        self.assertEqual(digest(left), digest(right))

    def test_digest_matches_sha256_of_canonical_bytes(self):
        value = {"schema": "x", "n": 7}
        expected = "sha256:" + hashlib.sha256(b'{"n":7,"schema":"x"}').hexdigest()
        self.assertEqual(digest(value), expected)

    def test_unicode_is_utf8_not_escaped(self):
        self.assertEqual(canonical_bytes({"x": "café"}), '{"x":"café"}'.encode("utf-8"))

    def test_floats_are_rejected(self):
        with self.assertRaises(CanonicalError):
            canonical_bytes({"x": 1.5})
        with self.assertRaises(CanonicalError):
            canonical_bytes([0.0])

    def test_non_string_keys_are_rejected(self):
        with self.assertRaises(CanonicalError):
            canonical_bytes({1: "x"})

    def test_bool_and_int_are_distinct_json_types(self):
        self.assertNotEqual(canonical_bytes(True), canonical_bytes(1))


if __name__ == "__main__":
    unittest.main()
