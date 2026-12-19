"""Command line and line-delimited JSON interface for Proof-Carrying Actions."""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

from . import __version__
from .canonical import CanonicalError
from .ed25519 import public_key
from .engine import decide
from .ledger import LedgerError, append_receipt, verify_ledger, verify_ledger_hashes
from .schema import ERROR_SCHEMA, ValidationError, validate_policy, validate_request
from .signed import (
    SignedRecordError,
    build_approval_body,
    build_checkpoint_body,
    decode_base64url,
    encode_public_key,
    sign_approval,
    sign_checkpoint,
    verify_approval_for_decision,
    verify_checkpoints,
)

EXIT_OK = 0
EXIT_ERROR = 2


def _compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def _pretty(value):
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)


def _emit_error(message, stream):
    print(_compact({"schema": ERROR_SCHEMA, "error": str(message)}), file=stream)


def _read_json_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def _now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_seed(path):
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read().strip()
    if text.startswith("base64url:"):
        seed = decode_base64url(text, "seed")
    else:
        text = text[2:] if text.startswith("0x") else text
        try:
            seed = bytes.fromhex(text)
        except ValueError as exc:
            raise SignedRecordError("seed must be hex or base64url") from exc
    if len(seed) != 32:
        raise SignedRecordError("seed must be 32 bytes")
    return seed


def _read_envelopes(path):
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read().strip()
    if not text:
        return []
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        envelopes = []
        for line_number, raw in enumerate(text.splitlines(), start=1):
            if not raw.strip():
                continue
            try:
                envelopes.append(json.loads(raw))
            except json.JSONDecodeError as exc:
                raise SignedRecordError(
                    f"line {line_number}: invalid JSON: {exc}"
                ) from exc
        return envelopes
    if isinstance(value, list):
        return value
    return [value]


def _run_check(args):
    try:
        policy = _read_json_file(args.policy)
        action = _read_json_file(args.action)
        context = {}
        if args.context:
            context = _read_json_file(args.context)
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        _emit_error(str(exc), sys.stderr)
        return EXIT_ERROR
    try:
        if not isinstance(context, dict):
            raise ValidationError("$context: must be an object")
        decision = decide(policy, action, context)
        if args.ledger:
            append_receipt(args.ledger, decision)
    except (ValidationError, CanonicalError, LedgerError) as exc:
        _emit_error(str(exc), sys.stderr)
        return EXIT_ERROR
    print(_pretty(decision))
    return EXIT_OK


def _run_validate(args):
    try:
        policy = _read_json_file(args.policy)
        validate_policy(policy)
    except (OSError, json.JSONDecodeError, UnicodeError, ValidationError, CanonicalError) as exc:
        _emit_error(str(exc), sys.stderr)
        return EXIT_ERROR
    print(_pretty({"schema": "pca.validation.v1", "valid": True, "rules": len(policy["rules"])}))
    return EXIT_OK


def _run_serve(args):
    try:
        policy = _read_json_file(args.policy)
        validate_policy(policy)
    except (OSError, json.JSONDecodeError, UnicodeError, ValidationError, CanonicalError) as exc:
        _emit_error(str(exc), sys.stderr)
        return EXIT_ERROR

    for raw in sys.stdin:
        if not raw.strip():
            continue
        try:
            request = json.loads(raw)
            validate_request(request)
            context = request.get("context", {})
            decision = decide(policy, request["action"], context)
            if args.ledger:
                append_receipt(args.ledger, decision)
        except (json.JSONDecodeError, ValidationError, CanonicalError, LedgerError) as exc:
            print(_compact({"schema": ERROR_SCHEMA, "error": str(exc)}), flush=True)
            continue
        print(_compact(decision), flush=True)
    return EXIT_OK


def _run_verify_ledger(args):
    try:
        result = verify_ledger(args.ledger)
    except (OSError, LedgerError, CanonicalError, UnicodeError) as exc:
        _emit_error(str(exc), sys.stderr)
        return EXIT_ERROR
    print(_pretty(result))
    return EXIT_OK


def _read_policy_action_context(args):
    policy = _read_json_file(args.policy)
    action = _read_json_file(args.action)
    context = _read_json_file(args.context) if args.context else {}
    return policy, action, context


def _run_public_key(args):
    try:
        seed = _read_seed(args.seed_file)
        result = {
            "schema": "pca.public_key.v1",
            "public_key": encode_public_key(public_key(seed)),
        }
    except (OSError, SignedRecordError, UnicodeError) as exc:
        _emit_error(str(exc), sys.stderr)
        return EXIT_ERROR
    print(_pretty(result))
    return EXIT_OK


def _run_sign_checkpoint(args):
    try:
        summary, hashes = verify_ledger_hashes(args.ledger)
        seq = summary["count"] if args.seq is None else args.seq
        if isinstance(seq, bool) or seq < 0 or seq > summary["count"]:
            raise SignedRecordError("seq is outside the ledger")
        body = build_checkpoint_body(
            ledger=args.ledger_id,
            seq=seq,
            head=hashes[seq],
            issued_at=args.issued_at or _now_utc(),
        )
        envelope = sign_checkpoint(body, args.key_id, _read_seed(args.seed_file))
    except (
        OSError,
        LedgerError,
        CanonicalError,
        SignedRecordError,
        UnicodeError,
    ) as exc:
        _emit_error(str(exc), sys.stderr)
        return EXIT_ERROR
    print(_pretty(envelope))
    return EXIT_OK


def _run_verify_checkpoints(args):
    try:
        keys = _read_json_file(args.keys)
        checkpoints = _read_envelopes(args.checkpoints)
        previous = _read_json_file(args.previous) if args.previous else None
        latest, summary = verify_checkpoints(
            args.ledger,
            checkpoints,
            keys,
            ledger_id=args.ledger_id,
            previous=previous,
        )
        result = {
            "schema": "pca.checkpoint_check.v1",
            "valid": True,
            "ledger": args.ledger_id,
            "ledger_count": summary["count"],
            "ledger_head": summary["head"],
            "checkpoint": latest,
        }
    except (
        OSError,
        json.JSONDecodeError,
        LedgerError,
        CanonicalError,
        SignedRecordError,
        UnicodeError,
    ) as exc:
        _emit_error(str(exc), sys.stderr)
        return EXIT_ERROR
    print(_pretty(result))
    return EXIT_OK


def _run_sign_approval(args):
    try:
        policy, action, context = _read_policy_action_context(args)
        decision = decide(policy, action, context)
        if decision.get("effect") != "ask" or not decision.get("approval_request"):
            raise SignedRecordError("decision effect is not ask")
        body = build_approval_body(
            request=decision["approval_request"],
            approval_id=args.approval_id,
            approver_key_id=args.approver_key_id,
            granted_at=args.granted_at or _now_utc(),
            expires_at=args.expires_at,
            single_use=not args.reusable,
        )
        envelope = sign_approval(
            body, args.approver_key_id, _read_seed(args.seed_file)
        )
    except (
        OSError,
        json.JSONDecodeError,
        ValidationError,
        CanonicalError,
        SignedRecordError,
        UnicodeError,
    ) as exc:
        _emit_error(str(exc), sys.stderr)
        return EXIT_ERROR
    print(_pretty(envelope))
    return EXIT_OK


def _run_verify_approval(args):
    try:
        policy, action, context = _read_policy_action_context(args)
        keys = _read_json_file(args.keys)
        envelope = _read_json_file(args.envelope)
        consumed = None
        if args.consumed:
            consumed = _read_json_file(args.consumed)
            if not isinstance(consumed, list) or any(not isinstance(x, str) for x in consumed):
                raise SignedRecordError("consumed file must be a JSON list of strings")
            consumed = set(consumed)
        body = verify_approval_for_decision(
            envelope,
            policy=policy,
            action=action,
            context=context,
            trusted_keys=keys,
            now=args.now or _now_utc(),
            allowed_skew_seconds=args.skew,
            consumed=consumed,
        )
        result = {
            "schema": "pca.approval_check.v1",
            "valid": True,
            "approval_id": body["approval_id"],
            "request": body["request"],
            "single_use": body["single_use"],
        }
    except (
        OSError,
        json.JSONDecodeError,
        ValidationError,
        CanonicalError,
        SignedRecordError,
        UnicodeError,
    ) as exc:
        _emit_error(str(exc), sys.stderr)
        return EXIT_ERROR
    print(_pretty(result))
    return EXIT_OK


def build_parser():
    parser = argparse.ArgumentParser(
        prog="pca",
        description="Portable decision gate for AI agent actions.",
    )
    parser.add_argument("-V", "--version", action="version", version=__version__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("version", help="Print the version.")

    check = subparsers.add_parser("check", help="Decide one action.")
    check.add_argument("--policy", required=True)
    check.add_argument("--action", required=True)
    check.add_argument("--context")
    check.add_argument("--ledger")
    check.set_defaults(func=_run_check)

    validate = subparsers.add_parser("validate", help="Validate a policy file.")
    validate.add_argument("--policy", required=True)
    validate.set_defaults(func=_run_validate)

    serve = subparsers.add_parser("serve", help="Read request JSON lines from stdin.")
    serve.add_argument("--policy", required=True)
    serve.add_argument("--ledger")
    serve.set_defaults(func=_run_serve)

    verify = subparsers.add_parser("verify-ledger", help="Verify a receipt ledger.")
    verify.add_argument("--ledger", required=True)
    verify.set_defaults(func=_run_verify_ledger)

    public = subparsers.add_parser("public-key", help="Print the Ed25519 public key for a seed file.")
    public.add_argument("--seed-file", required=True)
    public.set_defaults(func=_run_public_key)

    sign_checkpoint = subparsers.add_parser(
        "sign-checkpoint", help="Sign a checkpoint for a ledger."
    )
    sign_checkpoint.add_argument("--ledger", required=True)
    sign_checkpoint.add_argument("--ledger-id", required=True)
    sign_checkpoint.add_argument("--key-id", required=True)
    sign_checkpoint.add_argument("--seed-file", required=True)
    sign_checkpoint.add_argument("--issued-at")
    sign_checkpoint.add_argument("--seq", type=int)
    sign_checkpoint.set_defaults(func=_run_sign_checkpoint)

    verify_checkpoints = subparsers.add_parser(
        "verify-checkpoints", help="Verify signed checkpoints against a ledger."
    )
    verify_checkpoints.add_argument("--ledger", required=True)
    verify_checkpoints.add_argument("--ledger-id", required=True)
    verify_checkpoints.add_argument("--checkpoints", required=True)
    verify_checkpoints.add_argument("--keys", required=True)
    verify_checkpoints.add_argument("--previous")
    verify_checkpoints.set_defaults(func=_run_verify_checkpoints)

    sign_approval = subparsers.add_parser(
        "sign-approval", help="Sign an approval for an ask decision."
    )
    sign_approval.add_argument("--policy", required=True)
    sign_approval.add_argument("--action", required=True)
    sign_approval.add_argument("--context")
    sign_approval.add_argument("--approval-id", required=True)
    sign_approval.add_argument("--approver-key-id", required=True)
    sign_approval.add_argument("--seed-file", required=True)
    sign_approval.add_argument("--granted-at")
    sign_approval.add_argument("--expires-at", required=True)
    sign_approval.add_argument("--reusable", action="store_true")
    sign_approval.set_defaults(func=_run_sign_approval)

    verify_approval = subparsers.add_parser(
        "verify-approval", help="Verify a signed approval for a decision."
    )
    verify_approval.add_argument("--policy", required=True)
    verify_approval.add_argument("--action", required=True)
    verify_approval.add_argument("--context")
    verify_approval.add_argument("--envelope", required=True)
    verify_approval.add_argument("--keys", required=True)
    verify_approval.add_argument("--now")
    verify_approval.add_argument("--skew", type=float, default=0)
    verify_approval.add_argument("--consumed")
    verify_approval.set_defaults(func=_run_verify_approval)

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "version":
        print(__version__)
        return EXIT_OK
    try:
        return args.func(args)
    except BrokenPipeError:
        try:
            devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(devnull, sys.stdout.fileno())
        except OSError:
            pass
        return EXIT_OK
