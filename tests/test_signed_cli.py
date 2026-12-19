import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "examples")
SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"


def run_cli(args, stdin=None):
    return subprocess.run(
        [sys.executable, "-m", "pca"] + args,
        cwd=ROOT,
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


class SignedCliTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.base = self.tempdir.name
        self.seed_file = self.path("seed.txt")
        self.write(self.seed_file, SEED + "\n")
        self.ledger = self.path("ledger.jsonl")
        result = run_cli([
            "check",
            "--policy", os.path.join(EXAMPLES, "policy.json"),
            "--action", os.path.join(EXAMPLES, "action_ask.json"),
            "--context", os.path.join(EXAMPLES, "context_dev.json"),
            "--ledger", self.ledger,
        ])
        self.assertEqual(result.returncode, 0, result.stderr)

    def path(self, name):
        return os.path.join(self.base, name)

    def write(self, path, text):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def keys_file(self, key_id="test-key", seed_file=None):
        result = run_cli(["public-key", "--seed-file", seed_file or self.seed_file])
        self.assertEqual(result.returncode, 0, result.stderr)
        public = json.loads(result.stdout)["public_key"]
        path = self.path(f"keys-{key_id}.json")
        self.write(path, json.dumps({key_id: public}))
        return path

    def test_checkpoint_commands(self):
        result = run_cli([
            "sign-checkpoint",
            "--ledger", self.ledger,
            "--ledger-id", "ledger-test",
            "--key-id", "test-key",
            "--seed-file", self.seed_file,
            "--issued-at", "2026-12-19T10:00:00Z",
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        envelope = json.loads(result.stdout)
        self.assertEqual(envelope["schema"], "pca.signed_checkpoint.v1")
        checkpoints = self.write(self.path("checkpoints.json"), json.dumps([envelope]))
        keys = self.keys_file()
        result = run_cli([
            "verify-checkpoints",
            "--ledger", self.ledger,
            "--ledger-id", "ledger-test",
            "--checkpoints", checkpoints,
            "--keys", keys,
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertTrue(output["valid"])
        self.assertEqual(output["checkpoint"]["seq"], 1)
        bad = run_cli([
            "verify-checkpoints",
            "--ledger", self.ledger,
            "--ledger-id", "other-ledger",
            "--checkpoints", checkpoints,
            "--keys", keys,
        ])
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(json.loads(bad.stderr)["schema"], "pca.error.v1")

    def test_approval_commands(self):
        result = run_cli([
            "sign-approval",
            "--policy", os.path.join(EXAMPLES, "policy.json"),
            "--action", os.path.join(EXAMPLES, "action_ask.json"),
            "--context", os.path.join(EXAMPLES, "context_dev.json"),
            "--approval-id", "apr-0001",
            "--approver-key-id", "approver-key",
            "--seed-file", self.seed_file,
            "--granted-at", "2026-12-19T09:55:00Z",
            "--expires-at", "2026-12-19T10:15:00Z",
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        envelope_path = self.write(self.path("approval.json"), result.stdout)
        keys = self.keys_file("approver-key")
        args = [
            "verify-approval",
            "--policy", os.path.join(EXAMPLES, "policy.json"),
            "--action", os.path.join(EXAMPLES, "action_ask.json"),
            "--context", os.path.join(EXAMPLES, "context_dev.json"),
            "--envelope", envelope_path,
            "--keys", keys,
        ]
        valid = run_cli(args + ["--now", "2026-12-19T10:00:00Z"])
        self.assertEqual(valid.returncode, 0, valid.stderr)
        output = json.loads(valid.stdout)
        self.assertTrue(output["valid"])
        self.assertEqual(output["approval_id"], "apr-0001")

        consumed = self.write(self.path("consumed.json"), json.dumps(["apr-0001"]))
        replay = run_cli(
            args + ["--now", "2026-12-19T10:00:00Z", "--consumed", consumed]
        )
        self.assertEqual(replay.returncode, 2)
        self.assertIn("already consumed", json.loads(replay.stderr)["error"])

        expired = run_cli(args + ["--now", "2026-12-19T10:15:00Z"])
        self.assertEqual(expired.returncode, 2)
        self.assertIn("expired", json.loads(expired.stderr)["error"])

    def test_bad_seed_and_non_ask_approval(self):
        bad_seed = self.write(self.path("bad-seed.txt"), "not-a-seed")
        result = run_cli(["public-key", "--seed-file", bad_seed])
        self.assertEqual(result.returncode, 2)
        result = run_cli([
            "sign-approval",
            "--policy", os.path.join(EXAMPLES, "policy.json"),
            "--action", os.path.join(EXAMPLES, "action_allow.json"),
            "--approval-id", "apr-0001",
            "--approver-key-id", "key",
            "--seed-file", self.seed_file,
            "--expires-at", "2026-12-19T10:15:00Z",
            "--granted-at", "2026-12-19T09:55:00Z",
        ])
        self.assertEqual(result.returncode, 2)
        self.assertIn("not ask", json.loads(result.stderr)["error"])


if __name__ == "__main__":
    unittest.main()
