#!/usr/bin/env python3
"""Example adapter from MCP tools/call messages to PCA decisions.

This file is an example outside the pca package. It translates a small,
fixed mapping of tool names into generic PCA actions, then calls the
reference engine.

Trust boundary: the context is loaded only from the trusted host context
file passed with --context. Tool names and arguments are treated as
untrusted model output and are never used to build context.
"""

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pca.canonical import CanonicalError, canonical_bytes
from pca.engine import decide
from pca.ledger import LedgerError, append_receipt
from pca.schema import (
    ERROR_SCHEMA,
    ValidationError,
    validate_context,
    validate_policy,
    validate_request,
)

# Demo tool names used by this example host. Real deployments should map
# their own MCP tools explicitly so an unknown tool cannot be misclassified.
TOOL_MAP = {
    "fs_read": {"kind": "file.read", "argument": "path", "target": "path"},
    "fs_write": {"kind": "file.write", "argument": "path", "target": "path"},
    "shell_exec": {
        "kind": "shell.exec",
        "argument": "command",
        "target": "shell",
        "attribute": "command",
    },
    "http_get": {
        "kind": "network.request",
        "argument": "url",
        "target": "url",
        "attributes": {"method": "GET"},
    },
}


class AdapterError(ValueError):
    """Raised when an MCP message cannot be represented faithfully."""


def _optional_action_id(message):
    raw = message.get("id")
    if raw is None or isinstance(raw, bool) or not isinstance(raw, (str, int)):
        return None
    candidate = f"mcp:{raw}"
    if len(candidate) > 200:
        raise AdapterError("MCP request id is too long for an action id")
    return candidate


def request_from_mcp(message):
    """Translate one MCP tools/call JSON-RPC message into a PCA request."""
    if not isinstance(message, dict):
        raise AdapterError("message must be a JSON object")
    if message.get("method") != "tools/call":
        raise AdapterError("only MCP tools/call messages are supported")
    params = message.get("params")
    if not isinstance(params, dict):
        raise AdapterError("tools/call params must be an object")
    name = params.get("name")
    if not isinstance(name, str) or not name:
        raise AdapterError("tools/call params.name must be a non-empty string")
    mapping = TOOL_MAP.get(name)
    if mapping is None:
        raise AdapterError(f"unmapped MCP tool: {name}")

    arguments = params.get("arguments", {})
    if not isinstance(arguments, dict):
        raise AdapterError("tools/call params.arguments must be an object")
    allowed = {mapping["argument"]}
    unexpected = sorted(set(arguments) - allowed)
    if unexpected:
        raise AdapterError(
            f"unexpected arguments for MCP tool {name}: {', '.join(unexpected)}"
        )
    value = arguments.get(mapping["argument"])
    if not isinstance(value, str) or not value.strip():
        raise AdapterError(
            f"MCP tool {name} requires a non-empty string argument '{mapping['argument']}'"
        )

    target = "shell" if mapping["target"] == "shell" else value

    action = {
        "schema": "pca.action.v1",
        "kind": mapping["kind"],
        "target": target,
    }
    action_id = _optional_action_id(message)
    if action_id is not None:
        action["id"] = action_id
    attributes = dict(mapping.get("attributes", {}))
    if "attribute" in mapping:
        attributes[mapping["attribute"]] = value
    if attributes:
        action["attributes"] = attributes

    return {"schema": "pca.request.v1", "action": action}


def _error(message):
    return {"schema": ERROR_SCHEMA, "error": str(message)}


def process_stream(stream, policy, context, ledger=None):
    """Read JSON lines, emit one compact decision or error line for each."""
    for raw in stream:
        if not raw.strip():
            continue
        try:
            message = json.loads(raw)
            request = request_from_mcp(message)
            validate_request(request)
            decision = decide(policy, request["action"], context)
            if ledger:
                append_receipt(ledger, decision)
        except (
            json.JSONDecodeError,
            AdapterError,
            ValidationError,
            CanonicalError,
            LedgerError,
        ) as exc:
            result = _error(exc)
        else:
            result = decision
        print(canonical_bytes(result).decode("utf-8"), flush=True)


def _read_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Translate example MCP tools/call messages into PCA decisions."
    )
    parser.add_argument("--policy", required=True, help="Path to a PCA v1 policy.")
    parser.add_argument(
        "--context",
        required=True,
        help="Trusted host context JSON file. Never take this from model output.",
    )
    parser.add_argument("--input", default="-", help="JSON-lines input file or '-'.")
    parser.add_argument("--ledger", help="Optional PCA receipt ledger to append to.")
    args = parser.parse_args(argv)

    try:
        policy = _read_json(args.policy)
        validate_policy(policy)
        context = _read_json(args.context)
        validate_context(context)
    except (
        OSError,
        json.JSONDecodeError,
        UnicodeError,
        ValidationError,
        CanonicalError,
    ) as exc:
        print(canonical_bytes(_error(exc)).decode("utf-8"), file=sys.stderr)
        return 2

    if args.input == "-":
        process_stream(sys.stdin, policy, context, args.ledger)
    else:
        with open(args.input, "r", encoding="utf-8") as handle:
            process_stream(handle, policy, context, args.ledger)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
