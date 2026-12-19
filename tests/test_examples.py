import json
import os
import unittest

from pca.engine import decide
from pca.schema import validate_policy

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_policy(relative):
    with open(os.path.join(ROOT, relative), encoding="utf-8") as handle:
        return json.load(handle)


class ExamplePolicyTests(unittest.TestCase):
    def test_all_example_policies_validate(self):
        paths = [
            os.path.join(ROOT, "examples", "policy.json"),
            os.path.join(ROOT, "examples", "policies", "desktop-agent.json"),
        ]
        for path in paths:
            with open(path, encoding="utf-8") as handle:
                validate_policy(json.load(handle))

    def test_desktop_agent_policy_covers_core_effects(self):
        policy = load_policy(os.path.join("examples", "policies", "desktop-agent.json"))
        cases = [
            ({"kind": "file.read", "target": "/workspace/a.txt"}, "allow"),
            ({"kind": "file.read", "target": "/secrets/token"}, "deny"),
            ({"kind": "file.write", "target": "/workspace/a.txt"}, "allow"),
            ({"kind": "file.write", "target": "/etc/hosts"}, "ask"),
            ({"kind": "file.delete", "target": "/workspace/a.txt"}, "ask"),
            ({"kind": "file.delete", "target": "/secrets/token"}, "deny"),
            ({"kind": "shell.exec", "attributes": {"command": "git status"}}, "ask"),
            ({"kind": "shell.exec", "attributes": {"command": "rm -rf /"}}, "deny"),
            ({"kind": "desktop.inspect"}, "allow"),
            ({"kind": "desktop.input"}, "ask"),
            ({"kind": "process.spawn"}, "ask"),
            ({"kind": "network.request"}, "ask"),
            ({"kind": "unknown.tool"}, "deny"),
        ]
        context = {"environment": "development"}
        for action, expected in cases:
            action = {"schema": "pca.action.v1", **action}
            decision = decide(policy, action, context)
            self.assertEqual(decision["effect"], expected, action)

        production = decide(
            policy,
            {
                "schema": "pca.action.v1",
                "kind": "shell.exec",
                "attributes": {"command": "git status"},
            },
            {"environment": "production"},
        )
        self.assertEqual(production["effect"], "deny")


if __name__ == "__main__":
    unittest.main()
