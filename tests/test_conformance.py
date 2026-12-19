import json
import os
import unittest

from pca.canonical import canonical_bytes, digest
from pca.engine import decide
from pca.schema import validate_policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS_PATH = os.path.join(ROOT, "spec", "conformance", "vectors.json")
DECISIONS_PATH = os.path.join(ROOT, "spec", "conformance", "decisions.json")


class ConformanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(VECTORS_PATH, encoding="utf-8") as handle:
            cls.data = json.load(handle)
        cls.policies = cls.data["policies"]
        for policy in cls.policies.values():
            validate_policy(policy)
        with open(DECISIONS_PATH, encoding="utf-8") as handle:
            cls.decisions = {case["name"]: case["decision"] for case in json.load(handle)["vectors"]}

    def test_all_vectors(self):
        self.assertGreater(len(self.data["vectors"]), 20)
        for vector in self.data["vectors"]:
            with self.subTest(vector=vector["name"]):
                policy = self.policies[vector["policy"]]
                decision = decide(policy, vector["action"], vector.get("context", {}))
                expect = vector["expect"]
                self.assertEqual(decision["effect"], expect["effect"])
                self.assertEqual(decision["rule"], expect["rule"])
                self.assertEqual(decision["matched_rules"], expect["matched_rules"])
                if expect["effect"] == "ask":
                    self.assertTrue(decision["approval_request"].startswith("sha256:"))
                else:
                    self.assertIsNone(decision["approval_request"])
                self.assertEqual(decision, self.decisions[vector["name"]])

    def test_vector_names_are_unique(self):
        names = [vector["name"] for vector in self.data["vectors"]]
        self.assertEqual(len(names), len(set(names)))

    def test_canonical_json_samples(self):
        samples = self.data["canonical_json_samples"]
        self.assertGreater(len(samples), 0)
        for sample in samples:
            with self.subTest(sample=sample["name"]):
                encoded = canonical_bytes(sample["value"])
                self.assertEqual(encoded.decode("utf-8"), sample["canonical"])
                self.assertEqual(digest(sample["value"]), sample["digest"])


if __name__ == "__main__":
    unittest.main()
