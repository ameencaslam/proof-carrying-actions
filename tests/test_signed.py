import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from pca import ed25519
from pca.canonical import GENESIS_HASH, canonical_bytes
from pca.engine import decide
from pca.ledger import append_receipt, verify_ledger_hashes
from pca.signed import (
    SignedRecordError,
    build_approval_body,
    build_checkpoint_body,
    decode_base64url,
    encode_public_key,
    sign_approval,
    sign_checkpoint,
    verify_approval_for_decision,
    verify_checkpoints,
    verify_signed_approval,
    verify_signed_checkpoint,
)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLES = os.path.join(ROOT, "examples")

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
OTHER_SEED = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
NOW = datetime(2026, 12, 19, 10, 0, 0, tzinfo=timezone.utc)
SEED_TEXT = "2026-12-19T10:00:00Z"


def load_examples():
    with open(os.path.join(EXAMPLES, "policy.json"), encoding="utf-8") as handle:
        policy = json.load(handle)
    with open(os.path.join(EXAMPLES, "action_ask.json"), encoding="utf-8") as handle:
        action = json.load(handle)
    with open(os.path.join(EXAMPLES, "context_dev.json"), encoding="utf-8") as handle:
        context = json.load(handle)
    return policy, action, context


def example_decision():
    return decide(*load_examples())


class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vectors(self):
        vectors = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                bytes.fromhex("72"),
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                bytes.fromhex("af82"),
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ]
        for seed_hex, public_hex, message, signature_hex in vectors:
            seed = bytes.fromhex(seed_hex)
            public = bytes.fromhex(public_hex)
            signature = bytes.fromhex(signature_hex)
            self.assertEqual(ed25519.public_key(seed), public)
            self.assertEqual(ed25519.sign(seed, message), signature)
            self.assertTrue(ed25519.verify(public, message, signature))
            self.assertFalse(ed25519.verify(public, message + b"x", signature))
            bad_signature = signature[:63] + bytes([signature[63] ^ 1])
            self.assertFalse(ed25519.verify(public, message, bad_signature))

    def test_rejects_bad_lengths(self):
        self.assertFalse(ed25519.verify(b"x" * 31, b"m", b"s" * 64))
        self.assertFalse(ed25519.verify(ed25519.public_key(SEED), b"m", b"s" * 63))
        with self.assertRaises(ValueError):
            ed25519.public_key(b"x")
        with self.assertRaises(ValueError):
            ed25519.sign(b"x", b"m")
        with self.assertRaises(ValueError):
            ed25519.sign(SEED, "not bytes")


class SignedVectorTests(unittest.TestCase):
    def test_signed_conformance_vectors(self):
        with open(os.path.join(ROOT, "spec", "conformance", "signed-vectors.json"), encoding="utf-8") as handle:
            vectors = json.load(handle)
        seed = bytes.fromhex(vectors["seed_hex"])
        public = encode_public_key(ed25519.public_key(seed))
        self.assertEqual(public, vectors["public_key"])
        keys = {
            "ledger-key-2026-01": public,
            "approver-key-ops-1": public,
        }
        for name, schema, domain, verify in [
            (
                "checkpoint",
                "pca.signed_checkpoint.v1",
                "pca.signed_checkpoint.v1\n",
                verify_signed_checkpoint,
            ),
            (
                "approval",
                "pca.signed_approval.v1",
                "pca.signed_approval.v1\n",
                verify_signed_approval,
            ),
        ]:
            vector = vectors[name]
            envelope = vector["envelope"]
            body = envelope["body"]
            expected_input = domain.encode("utf-8") + canonical_bytes(body)
            self.assertEqual(expected_input.decode("utf-8"), vector["canonical_signature_input"])
            self.assertEqual(
                ed25519.sign(seed, expected_input), decode_base64url(envelope["sig"])
            )
            self.assertEqual(envelope["schema"], schema)
            if name == "checkpoint":
                self.assertEqual(verify(envelope, keys)["seq"], 42)
            else:
                self.assertEqual(
                    verify(envelope, keys, now="2026-12-19T09:10:00Z")["approval_id"],
                    "apr-0001",
                )


class SignedCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tempdir.name, "ledger.jsonl")
        self.keys = {"ledger-key": encode_public_key(ed25519.public_key(SEED))}

    def tearDown(self):
        self.tempdir.cleanup()

    def _checkpoint(self, ledger_id="ledger-a", seq=1, head=None, seed=SEED, key_id="ledger-key"):
        if head is None:
            _, hashes = verify_ledger_hashes(self.ledger)
            head = hashes[seq]
        body = build_checkpoint_body(
            ledger=ledger_id,
            seq=seq,
            head=head,
            issued_at=SEED_TEXT,
        )
        return sign_checkpoint(body, key_id, seed)

    def test_sign_verify_and_tamper(self):
        append_receipt(self.ledger, example_decision())
        envelope = self._checkpoint(seq=1)
        body = verify_signed_checkpoint(envelope, self.keys)
        self.assertEqual(body["seq"], 1)
        expected = dict(envelope)
        expected["body"] = dict(body, ledger="ledger-b")
        with self.assertRaisesRegex(SignedRecordError, "does not verify"):
            verify_signed_checkpoint(expected, self.keys)

    def test_rejects_unknown_key_missing_fields_and_bad_types(self):
        envelope = self._checkpoint(seq=0, head=GENESIS_HASH)
        with self.assertRaisesRegex(SignedRecordError, "unknown key_id"):
            verify_signed_checkpoint(envelope, {"other": self.keys["ledger-key"]})
        bad_alg = dict(envelope, alg="rsa")
        with self.assertRaisesRegex(SignedRecordError, "alg"):
            verify_signed_checkpoint(bad_alg, self.keys)
        bad_sig = dict(envelope, sig="base64url:not valid!")
        with self.assertRaises(SignedRecordError):
            verify_signed_checkpoint(bad_sig, self.keys)
        with self.assertRaises(SignedRecordError):
            decode_base64url("base64url:AAAA=")
        with self.assertRaises(SignedRecordError):
            build_checkpoint_body(
                ledger="ledger-a", seq=1, count=2, head=GENESIS_HASH, issued_at=SEED_TEXT
            )
        with self.assertRaises(SignedRecordError):
            build_checkpoint_body(
                ledger="ledger-a", seq=1, head="sha256:abc", issued_at=SEED_TEXT
            )

    def test_verify_checkpoints_against_ledger_and_pinning(self):
        decision = example_decision()
        first = append_receipt(self.ledger, decision)
        second = append_receipt(self.ledger, decision)
        checkpoint_one = self._checkpoint(seq=1, head=first["hash"])
        checkpoint_two = self._checkpoint(seq=2, head=second["hash"])
        latest, summary = verify_checkpoints(
            self.ledger, [checkpoint_one, checkpoint_two], self.keys, ledger_id="ledger-a"
        )
        self.assertEqual(latest["seq"], 2)
        self.assertEqual(summary["count"], 2)
        self.assertEqual(latest["head"], second["hash"])

        with self.assertRaisesRegex(SignedRecordError, "ledger does not match"):
            verify_checkpoints(
                self.ledger, [checkpoint_one], self.keys, ledger_id="ledger-b"
            )
        with self.assertRaisesRegex(SignedRecordError, "head does not match"):
            verify_checkpoints(
                self.ledger,
                [self._checkpoint(seq=1, head=GENESIS_HASH)],
                self.keys,
                ledger_id="ledger-a",
            )
        with self.assertRaisesRegex(SignedRecordError, "shorter than the previous"):
            verify_checkpoints(
                self.ledger,
                [checkpoint_one],
                self.keys,
                ledger_id="ledger-a",
                previous={"seq": 3, "head": second["hash"]},
            )
        with self.assertRaisesRegex(SignedRecordError, "older than pinned"):
            verify_checkpoints(
                self.ledger,
                [checkpoint_one],
                self.keys,
                ledger_id="ledger-a",
                previous={"seq": 2, "head": second["hash"]},
            )
        with self.assertRaisesRegex(SignedRecordError, "conflicts with pinned"):
            verify_checkpoints(
                self.ledger,
                [checkpoint_two],
                self.keys,
                ledger_id="ledger-a",
                previous={"seq": 2, "head": first["hash"]},
            )
        with self.assertRaisesRegex(SignedRecordError, "must increase"):
            verify_checkpoints(
                self.ledger,
                [checkpoint_two, checkpoint_one],
                self.keys,
                ledger_id="ledger-a",
            )
        with self.assertRaisesRegex(SignedRecordError, "at least one checkpoint"):
            verify_checkpoints(self.ledger, [], self.keys, ledger_id="ledger-a")

    def test_empty_ledger_checkpoint_and_truncation(self):
        open(self.ledger, "w", encoding="utf-8").close()
        envelope = self._checkpoint(seq=0, head=GENESIS_HASH)
        latest, summary = verify_checkpoints(
            self.ledger, [envelope], self.keys, ledger_id="ledger-a"
        )
        self.assertEqual(latest["seq"], 0)
        self.assertEqual(summary["count"], 0)

        decision = example_decision()
        first = append_receipt(self.ledger, decision)
        second = append_receipt(self.ledger, decision)
        checkpoint_two = self._checkpoint(seq=2, head=second["hash"])
        # Remove the last receipt: the pinned checkpoint is now ahead of the ledger.
        with open(self.ledger, "r", encoding="utf-8") as handle:
            lines = handle.readlines()
        with open(self.ledger, "w", encoding="utf-8") as handle:
            handle.writelines(lines[:1])
        with self.assertRaisesRegex(SignedRecordError, "shorter than the previous"):
            verify_checkpoints(
                self.ledger,
                [checkpoint_two],
                self.keys,
                ledger_id="ledger-a",
                previous={"seq": 2, "head": second["hash"]},
            )


class SignedApprovalTests(unittest.TestCase):
    def setUp(self):
        self.policy, self.action, self.context = load_examples()
        self.decision = decide(self.policy, self.action, self.context)
        self.assertTrue(self.decision["effect"] == "ask")
        self.request = self.decision["approval_request"]
        self.approver_seed = SEED
        self.approver_key_id = "approver-key-ops-1"
        self.keys = {
            self.approver_key_id: encode_public_key(ed25519.public_key(SEED)),
            "ledger-key": encode_public_key(ed25519.public_key(OTHER_SEED)),
        }

    def _approval(self, **overrides):
        values = {
            "request": self.request,
            "approval_id": "apr-0001",
            "approver_key_id": self.approver_key_id,
            "granted_at": "2026-12-19T09:55:00Z",
            "expires_at": "2026-12-19T10:15:00Z",
            "single_use": True,
        }
        values.update(overrides)
        body = build_approval_body(**values)
        return sign_approval(body, self.approver_key_id, self.approver_seed)

    def test_verify_signature_time_and_binding(self):
        envelope = self._approval()
        body = verify_signed_approval(envelope, self.keys, now=NOW)
        self.assertEqual(body["request"], self.request)
        self.assertEqual(
            verify_approval_for_decision(
                envelope,
                policy=self.policy,
                action=self.action,
                context=self.context,
                trusted_keys=self.keys,
                now=NOW,
            )["approval_id"],
            "apr-0001",
        )

    def test_rejects_wrong_key_and_modified_body(self):
        envelope = self._approval()
        with self.assertRaisesRegex(SignedRecordError, "unknown key_id"):
            verify_signed_approval(envelope, {}, now=NOW)
        other = dict(self.keys)
        other[self.approver_key_id] = encode_public_key(ed25519.public_key(OTHER_SEED))
        with self.assertRaisesRegex(SignedRecordError, "does not verify"):
            verify_signed_approval(envelope, other, now=NOW)
        modified = dict(envelope, body=dict(envelope["body"], expires_at="2026-12-19T11:15:00Z"))
        with self.assertRaisesRegex(SignedRecordError, "does not verify"):
            verify_signed_approval(modified, self.keys, now=NOW)
        with self.assertRaisesRegex(SignedRecordError, "approver_key_id"):
            sign_approval(envelope["body"], "ledger-key", OTHER_SEED)
        wrong_key_id = dict(envelope, key_id="ledger-key")
        with self.assertRaisesRegex(SignedRecordError, "key_id must equal approver_key_id"):
            verify_signed_approval(wrong_key_id, self.keys, now=NOW)

    def test_rejects_expired_future_and_bad_body_times(self):
        envelope = self._approval()
        with self.assertRaisesRegex(SignedRecordError, "expired"):
            verify_signed_approval(
                envelope, self.keys, now=datetime(2026, 12, 19, 10, 15, 0, tzinfo=timezone.utc)
            )
        future = self._approval(
            granted_at="2026-12-19T10:00:05Z",
            expires_at="2026-12-19T10:15:05Z",
        )
        with self.assertRaisesRegex(SignedRecordError, "future"):
            verify_signed_approval(future, self.keys, now=NOW)
        body = verify_signed_approval(future, self.keys, now=NOW, allowed_skew_seconds=10)
        self.assertEqual(body["approval_id"], "apr-0001")
        with self.assertRaisesRegex(SignedRecordError, "after granted_at"):
            build_approval_body(
                request=self.request,
                approval_id="apr-0002",
                approver_key_id=self.approver_key_id,
                granted_at="2026-12-19T10:00:00Z",
                expires_at="2026-12-19T09:00:00Z",
            )
        with self.assertRaises(SignedRecordError):
            build_approval_body(
                request="not-a-digest",
                approval_id="apr-0002",
                approver_key_id=self.approver_key_id,
                granted_at="2026-12-19T10:00:00Z",
                expires_at="2026-12-19T11:00:00Z",
            )

    def test_rejects_invalid_allowed_skew(self):
        envelope = self._approval()
        for skew in (float("nan"), float("inf"), -1, 86401):
            with self.assertRaisesRegex(SignedRecordError, "allowed_skew_seconds"):
                verify_signed_approval(
                    envelope, self.keys, now=NOW, allowed_skew_seconds=skew
                )

    def test_rejects_replay_wrong_decision_scope_and_non_ask(self):
        envelope = self._approval()
        with self.assertRaisesRegex(SignedRecordError, "already consumed"):
            verify_approval_for_decision(
                envelope,
                policy=self.policy,
                action=self.action,
                context=self.context,
                trusted_keys=self.keys,
                now=NOW,
                consumed={"apr-0001"},
            )
        reusable = self._approval(single_use=False)
        verify_approval_for_decision(
            reusable,
            policy=self.policy,
            action=self.action,
            context=self.context,
            trusted_keys=self.keys,
            now=NOW,
            consumed={"apr-0001"},
        )
        with self.assertRaisesRegex(SignedRecordError, "not authorized"):
            verify_approval_for_decision(
                envelope,
                policy=self.policy,
                action=self.action,
                context=self.context,
                trusted_keys=self.keys,
                now=NOW,
                authorize=lambda body, decision: False,
            )
        modified_action = dict(self.action, target="different-target")
        with self.assertRaisesRegex(SignedRecordError, "does not match decision"):
            verify_approval_for_decision(
                envelope,
                policy=self.policy,
                action=modified_action,
                context=self.context,
                trusted_keys=self.keys,
                now=NOW,
            )
        allow_policy = {"schema": "pca.policy.v1", "default": "allow", "rules": []}
        with self.assertRaisesRegex(SignedRecordError, "not ask"):
            verify_approval_for_decision(
                envelope,
                policy=allow_policy,
                action=self.action,
                context=self.context,
                trusted_keys=self.keys,
                now=NOW,
            )


if __name__ == "__main__":
    unittest.main()
