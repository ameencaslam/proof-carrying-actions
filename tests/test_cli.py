import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "examples")


def run_cli(args, stdin=None):
    return subprocess.run(
        [sys.executable, "-m", "pca"] + args,
        cwd=ROOT,
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tempdir.name, "ledger.jsonl")

    def tearDown(self):
        self.tempdir.cleanup()

    def test_check_allow(self):
        result = run_cli([
            "check",
            "--policy", os.path.join(EXAMPLES, "policy.json"),
            "--action", os.path.join(EXAMPLES, "action_allow.json"),
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        decision = json.loads(result.stdout)
        self.assertEqual(decision["effect"], "allow")

    def test_check_ask_with_context(self):
        result = run_cli([
            "check",
            "--policy", os.path.join(EXAMPLES, "policy.json"),
            "--action", os.path.join(EXAMPLES, "action_ask.json"),
            "--context", os.path.join(EXAMPLES, "context_dev.json"),
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        decision = json.loads(result.stdout)
        self.assertEqual(decision["effect"], "ask")
        self.assertIsNotNone(decision["approval_request"])

    def test_check_deny(self):
        result = run_cli([
            "check",
            "--policy", os.path.join(EXAMPLES, "policy.json"),
            "--action", os.path.join(EXAMPLES, "action_deny.json"),
            "--context", os.path.join(EXAMPLES, "context_dev.json"),
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["effect"], "deny")

    def test_validate(self):
        result = run_cli(["validate", "--policy", os.path.join(EXAMPLES, "policy.json")])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"schema": "pca.validation.v1", "valid": True, "rules": 8})

    def test_serve_and_ledger(self):
        with open(os.path.join(EXAMPLES, "requests.jsonl"), encoding="utf-8") as handle:
            payload = handle.read()
        result = run_cli([
            "serve",
            "--policy", os.path.join(EXAMPLES, "policy.json"),
            "--ledger", self.ledger,
        ], stdin=payload)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual([line["effect"] for line in lines], ["allow", "ask", "deny"])
        verify = run_cli(["verify-ledger", "--ledger", self.ledger])
        self.assertEqual(verify.returncode, 0, verify.stderr)
        summary = json.loads(verify.stdout)
        self.assertTrue(summary["valid"])
        self.assertEqual(summary["count"], 3)

    def test_serve_bad_line_returns_error_and_continues(self):
        valid = json.dumps({
            "schema": "pca.request.v1",
            "action": {"schema": "pca.action.v1", "kind": "file.write", "target": "/workspace/a"},
        })
        result = run_cli([
            "serve",
            "--policy", os.path.join(EXAMPLES, "policy.json"),
        ], stdin="not json\n\n" + valid + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["schema"], "pca.error.v1")
        self.assertEqual(lines[1]["effect"], "allow")

    def test_serve_rejects_bad_policy(self):
        bad = os.path.join(self.tempdir.name, "bad.json")
        with open(bad, "w", encoding="utf-8") as handle:
            json.dump({"schema": "pca.policy.v1", "default": "bad", "rules": []}, handle)
        result = run_cli(["serve", "--policy", bad], stdin="")
        self.assertEqual(result.returncode, 2)
        self.assertIn("pca.error.v1", result.stderr)

    def test_invalid_action_fails_check(self):
        bad = os.path.join(self.tempdir.name, "action.json")
        with open(bad, "w", encoding="utf-8") as handle:
            json.dump({"schema": "pca.action.v1"}, handle)
        result = run_cli([
            "check",
            "--policy", os.path.join(EXAMPLES, "policy.json"),
            "--action", bad,
        ])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["schema"], "pca.error.v1")

    def test_verify_ledger_failure(self):
        with open(self.ledger, "w", encoding="utf-8") as handle:
            handle.write("bad\n")
        result = run_cli(["verify-ledger", "--ledger", self.ledger])
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stderr)["schema"], "pca.error.v1")

    def test_version(self):
        for flag in (["version"], ["--version"], ["-V"]):
            result = run_cli(flag)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "1.2.0")


if __name__ == "__main__":
    unittest.main()
