import copy
import json
import os
import unittest

from pca.schema import (
    ACTION_SCHEMA,
    POLICY_SCHEMA,
    ValidationError,
    validate_action,
    validate_context,
    validate_policy,
    validate_request,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def base_policy():
    return {
        "schema": POLICY_SCHEMA,
        "default": "deny",
        "rules": [
            {
                "id": "r1",
                "match": {"kind": "test"},
                "effect": "allow",
                "reason": "test rule",
            }
        ],
    }


class SchemaTests(unittest.TestCase):
    def test_example_policy_is_valid(self):
        with open(os.path.join(ROOT, "examples", "policy.json"), encoding="utf-8") as handle:
            policy = json.load(handle)
        validate_policy(policy)

    def test_policy_rejects_unknown_field(self):
        policy = base_policy()
        policy["extra"] = 1
        with self.assertRaisesRegex(ValidationError, "unknown field"):
            validate_policy(policy)

    def test_policy_rejects_duplicate_rule_id(self):
        policy = base_policy()
        duplicate = copy.deepcopy(policy["rules"][0])
        policy["rules"].append(duplicate)
        with self.assertRaisesRegex(ValidationError, "duplicate rule id"):
            validate_policy(policy)

    def test_policy_rejects_bad_effect(self):
        policy = base_policy()
        policy["rules"][0]["effect"] = "permit"
        with self.assertRaises(ValidationError):
            validate_policy(policy)

    def test_policy_rejects_float(self):
        policy = base_policy()
        policy["rules"][0]["match"]["attributes.x"] = 1.5
        with self.assertRaisesRegex(ValidationError, "floating-point"):
            validate_policy(policy)

    def test_policy_rejects_unknown_operator(self):
        policy = base_policy()
        policy["rules"][0]["match"]["attributes.x"] = {"regex": ".*"}
        with self.assertRaisesRegex(ValidationError, "unknown operator"):
            validate_policy(policy)

    def test_policy_rejects_empty_condition_object(self):
        policy = base_policy()
        policy["rules"][0]["match"]["attributes.x"] = {}
        with self.assertRaises(ValidationError):
            validate_policy(policy)

    def test_policy_rejects_numeric_operator_on_bool(self):
        policy = base_policy()
        policy["rules"][0]["match"]["attributes.x"] = {"gt": True}
        with self.assertRaises(ValidationError):
            validate_policy(policy)

    def test_action_requires_kind(self):
        with self.assertRaisesRegex(ValidationError, "missing required field 'kind'"):
            validate_action({"schema": ACTION_SCHEMA})

    def test_action_rejects_unknown_field(self):
        with self.assertRaisesRegex(ValidationError, "unknown field"):
            validate_action({"schema": ACTION_SCHEMA, "kind": "x", "os": "linux"})

    def test_context_must_be_object(self):
        with self.assertRaises(ValidationError):
            validate_context([])

    def test_request_accepts_optional_context(self):
        request = {
            "schema": "pca.request.v1",
            "action": {"schema": ACTION_SCHEMA, "kind": "test"},
        }
        validate_request(request)

    def test_request_rejects_wrong_schema(self):
        request = {
            "schema": "pca.request.v0",
            "action": {"schema": ACTION_SCHEMA, "kind": "test"},
        }
        with self.assertRaises(ValidationError):
            validate_request(request)

    def test_rejects_trailing_newline_in_rule_id_and_field_path(self):
        for rule in [
            {"id": "r1\n", "match": {"kind": {"eq": "x"}}, "effect": "allow", "reason": "x"},
            {"id": "r1", "match": {"kind\n": {"eq": "x"}}, "effect": "allow", "reason": "x"},
        ]:
            policy = {"schema": "pca.policy.v1", "default": "allow", "rules": [rule]}
            with self.assertRaises(ValidationError):
                validate_policy(policy)


if __name__ == "__main__":
    unittest.main()
