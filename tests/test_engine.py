import copy
import json
import os
import unittest

from pca.canonical import digest
from pca.engine import decide
from pca.schema import ValidationError

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "examples")


def load(name):
    with open(os.path.join(EXAMPLES, name), encoding="utf-8") as handle:
        return json.load(handle)


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.policy = load("policy.json")
        self.allow = load("action_allow.json")
        self.ask = load("action_ask.json")
        self.deny = load("action_deny.json")
        self.dev = load("context_dev.json")

    def test_workspace_write_is_allowed(self):
        decision = decide(self.policy, self.allow, {})
        self.assertEqual(decision["effect"], "allow")
        self.assertEqual(decision["rule"], "allow-workspace-write")
        self.assertEqual(decision["matched_rules"], ["allow-workspace-write"])
        self.assertIsNone(decision["approval_request"])

    def test_shell_in_dev_asks_with_approval_request(self):
        decision = decide(self.policy, self.ask, self.dev)
        self.assertEqual(decision["effect"], "ask")
        self.assertEqual(decision["rule"], "ask-shell")
        self.assertTrue(decision["approval_request"].startswith("sha256:"))
        self.assertEqual(len(decision["approval_request"]), 71)

    def test_destructive_shell_is_denied(self):
        decision = decide(self.policy, self.deny, self.dev)
        self.assertEqual(decision["effect"], "deny")
        self.assertEqual(decision["rule"], "deny-destructive-shell")
        self.assertIsNone(decision["approval_request"])
        self.assertEqual(
            decision["matched_rules"],
            ["ask-shell", "deny-destructive-shell"],
        )

    def test_production_context_denies_ordinary_shell(self):
        decision = decide(self.policy, self.ask, {"environment": "production"})
        self.assertEqual(decision["effect"], "deny")
        self.assertEqual(decision["rule"], "deny-production-shell")

    def test_repeated_calls_are_deterministic(self):
        first = decide(self.policy, self.ask, self.dev)
        second = decide(copy.deepcopy(self.policy), copy.deepcopy(self.ask), copy.deepcopy(self.dev))
        self.assertEqual(first, second)
        self.assertEqual(digest(first), digest(second))

    def test_rule_order_does_not_change_decision_semantics(self):
        original = decide(self.policy, self.deny, self.dev)
        reversed_policy = copy.deepcopy(self.policy)
        reversed_policy["rules"].reverse()
        reordered = decide(reversed_policy, self.deny, self.dev)
        for key in ("effect", "reason", "rule", "matched_rules", "action", "context"):
            self.assertEqual(original[key], reordered[key])

    def test_context_changes_context_digest(self):
        one = decide(self.policy, self.allow, {})
        two = decide(self.policy, self.allow, {"trusted": True})
        self.assertEqual(one["action"], two["action"])
        self.assertNotEqual(one["context"], two["context"])
        self.assertEqual(one["effect"], two["effect"])

    def test_deny_overrides_allow_and_ask(self):
        policy = {
            "schema": "pca.policy.v1",
            "default": "allow",
            "rules": [
                {"id": "z-allow", "match": {"kind": "x"}, "effect": "allow", "reason": "allow"},
                {"id": "a-ask", "match": {"kind": "x"}, "effect": "ask", "reason": "ask"},
                {"id": "m-deny", "match": {"kind": "x"}, "effect": "deny", "reason": "deny"},
            ],
        }
        decision = decide(policy, {"schema": "pca.action.v1", "kind": "x"})
        self.assertEqual(decision["effect"], "deny")
        self.assertEqual(decision["rule"], "m-deny")
        self.assertEqual(decision["matched_rules"], ["a-ask", "m-deny", "z-allow"])

    def test_ask_has_lower_priority_than_deny(self):
        policy = {
            "schema": "pca.policy.v1",
            "default": "deny",
            "rules": [
                {"id": "a-allow", "match": {"kind": "x"}, "effect": "allow", "reason": "allow"},
                {"id": "b-ask", "match": {"kind": "x"}, "effect": "ask", "reason": "ask"},
            ],
        }
        decision = decide(policy, {"schema": "pca.action.v1", "kind": "x"})
        self.assertEqual(decision["effect"], "ask")
        self.assertEqual(decision["rule"], "b-ask")

    def test_invalid_policy_is_rejected(self):
        policy = {"schema": "pca.policy.v1", "default": "deny", "rules": []}
        policy["default"] = "maybe"
        with self.assertRaises(ValidationError):
            decide(policy, {"schema": "pca.action.v1", "kind": "x"})

    def test_missing_action_kind_is_rejected(self):
        with self.assertRaises(ValidationError):
            decide(self.policy, {"schema": "pca.action.v1"})


if __name__ == "__main__":
    unittest.main()
