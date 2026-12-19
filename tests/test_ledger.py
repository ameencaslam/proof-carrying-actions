import json
import os
import tempfile
import unittest

from pca.engine import decide
from pca.ledger import LedgerError, append_receipt, verify_ledger


def simple_decision(kind="x"):
    policy = {
        "schema": "pca.policy.v1",
        "default": "allow",
        "rules": [],
    }
    action = {"schema": "pca.action.v1", "kind": kind}
    return decide(policy, action)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tempdir.name, "ledger.jsonl")

    def tearDown(self):
        self.tempdir.cleanup()

    def test_empty_ledger_is_valid(self):
        open(self.path, "w", encoding="utf-8").close()
        summary = verify_ledger(self.path)
        self.assertTrue(summary["valid"])
        self.assertEqual(summary["count"], 0)

    def test_append_and_verify_chain(self):
        first = append_receipt(self.path, simple_decision("one"))
        second = append_receipt(self.path, simple_decision("two"))
        self.assertEqual(first["seq"], 1)
        self.assertEqual(second["seq"], 2)
        self.assertEqual(second["prev"], first["hash"])
        summary = verify_ledger(self.path)
        self.assertEqual(summary["count"], 2)
        self.assertEqual(summary["head"], second["hash"])

    def test_append_repairs_missing_trailing_newline(self):
        append_receipt(self.path, simple_decision("one"))
        with open(self.path, "rb") as handle:
            raw = handle.read()
        with open(self.path, "wb") as handle:
            handle.write(raw.rstrip(b"\n"))
        second = append_receipt(self.path, simple_decision("two"))
        self.assertEqual(second["seq"], 2)
        summary = verify_ledger(self.path)
        self.assertEqual(summary["count"], 2)

    def test_tampering_decision_is_detected(self):
        append_receipt(self.path, simple_decision("one"))
        with open(self.path, "r", encoding="utf-8") as handle:
            line = handle.readline()
        receipt = json.loads(line)
        receipt["decision"]["effect"] = "deny"
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(receipt, separators=(",", ":"), sort_keys=True) + "\n")
        with self.assertRaisesRegex(LedgerError, "hash does not match"):
            verify_ledger(self.path)

    def test_bad_prev_link_is_detected(self):
        append_receipt(self.path, simple_decision("one"))
        append_receipt(self.path, simple_decision("two"))
        with open(self.path, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
        second = json.loads(lines[1])
        second["prev"] = "sha256:" + ("1" * 64)
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(lines[0])
            handle.write(json.dumps(second, separators=(",", ":"), sort_keys=True) + "\n")
        with self.assertRaisesRegex(LedgerError, "prev hash"):
            verify_ledger(self.path)

    def test_bad_sequence_is_detected(self):
        append_receipt(self.path, simple_decision("one"))
        with open(self.path, "r", encoding="utf-8") as handle:
            receipt = json.loads(handle.readline())
        receipt["seq"] = 2
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(receipt, separators=(",", ":"), sort_keys=True) + "\n")
        with self.assertRaisesRegex(LedgerError, "seq must equal 1"):
            verify_ledger(self.path)

    def test_corrupt_ledger_is_not_extended(self):
        append_receipt(self.path, simple_decision("one"))
        with open(self.path, "a", encoding="utf-8") as handle:
            handle.write("not json\n")
        with self.assertRaises(LedgerError):
            append_receipt(self.path, simple_decision("two"))

    def test_missing_ledger_fails_verification(self):
        with self.assertRaisesRegex(LedgerError, "not found"):
            verify_ledger(self.path)


if __name__ == "__main__":
    unittest.main()
