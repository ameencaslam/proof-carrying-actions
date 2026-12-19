"""Command line and line-delimited JSON interface for Proof-Carrying Actions."""

import argparse
import json
import os
import sys

from . import __version__
from .canonical import CanonicalError
from .engine import decide
from .ledger import LedgerError, append_receipt, verify_ledger
from .schema import ERROR_SCHEMA, ValidationError, validate_policy, validate_request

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


def build_parser():
    parser = argparse.ArgumentParser(
        prog="pca",
        description="Portable decision gate for AI agent actions.",
    )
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
