"""Append-only hash-chained decision receipts."""

import json
import os

from .canonical import GENESIS_HASH, CanonicalError, digest
from .schema import ValidationError

RECEIPT_SCHEMA = "pca.receipt.v1"


class LedgerError(ValueError):
    """Raised when a ledger file is missing or fails verification."""


def _read_receipts(path):
    receipts = []
    with open(path, "r", encoding="utf-8") as handle:
        for line_number, raw in enumerate(handle, start=1):
            if not raw.strip():
                continue
            try:
                receipt = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise LedgerError(f"line {line_number}: invalid JSON: {exc}") from exc
            receipts.append(receipt)
    return receipts


def _receipt_body(receipt):
    return {
        "schema": receipt.get("schema"),
        "seq": receipt.get("seq"),
        "prev": receipt.get("prev"),
        "decision": receipt.get("decision"),
    }


def append_receipt(path, decision):
    """Append decision as the next receipt and return the stored receipt."""
    if not isinstance(decision, dict):
        raise LedgerError("decision must be an object")
    prev = GENESIS_HASH
    seq = 1
    if os.path.exists(path) and os.path.getsize(path) > 0:
        summary = verify_ledger(path)
        prev = summary["head"]
        seq = summary["count"] + 1

    receipt = {
        "schema": RECEIPT_SCHEMA,
        "seq": seq,
        "prev": prev,
        "decision": decision,
    }
    try:
        receipt["hash"] = digest(receipt)
    except CanonicalError as exc:
        raise LedgerError(f"cannot encode receipt: {exc}") from exc

    line = json.dumps(
        receipt,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ) + "\n"
    needs_newline = False
    if os.path.exists(path) and os.path.getsize(path) > 0:
        with open(path, "rb") as handle:
            handle.seek(-1, os.SEEK_END)
            needs_newline = handle.read(1) != b"\n"
    with open(path, "a", encoding="utf-8", newline="\n") as handle:
        if needs_newline:
            handle.write("\n")
        handle.write(line)
    return receipt


def verify_ledger_hashes(path):
    """Verify a ledger and return its summary plus hashes indexed by seq."""
    if not os.path.exists(path):
        raise LedgerError("ledger file not found")
    receipts = _read_receipts(path)
    prev = GENESIS_HASH
    hashes = [GENESIS_HASH]
    for index, receipt in enumerate(receipts, start=1):
        if not isinstance(receipt, dict):
            raise LedgerError(f"line {index}: receipt must be an object")
        if receipt.get("schema") != RECEIPT_SCHEMA:
            raise LedgerError(f"line {index}: schema must be '{RECEIPT_SCHEMA}'")
        if receipt.get("seq") != index or isinstance(receipt.get("seq"), bool):
            raise LedgerError(f"line {index}: seq must equal {index}")
        if receipt.get("prev") != prev:
            raise LedgerError(f"line {index}: prev hash does not match chain")
        if not isinstance(receipt.get("decision"), dict):
            raise LedgerError(f"line {index}: decision must be an object")
        expected_hash = digest(_receipt_body(receipt))
        if receipt.get("hash") != expected_hash:
            raise LedgerError(f"line {index}: hash does not match receipt")
        prev = expected_hash
        hashes.append(expected_hash)
    summary = {
        "schema": "pca.ledger.v1",
        "valid": True,
        "count": len(receipts),
        "head": prev,
    }
    return summary, hashes


def verify_ledger(path):
    """Verify sequence, chain links and receipt hashes. Return a summary."""
    return verify_ledger_hashes(path)[0]
