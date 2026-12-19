"""Canonical JSON and SHA-256 helpers.

Version 1 accepts JSON values without floating-point numbers. This keeps
canonical bytes identical across languages and runtimes.
"""

import hashlib
import json

GENESIS_HASH = "sha256:" + ("0" * 64)


class CanonicalError(ValueError):
    """Raised when a value cannot be encoded as v1 canonical JSON."""


def check_json_value(value, path="$"):
    """Validate that value only uses v1 JSON types."""
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        raise CanonicalError(
            f"{path}: floating-point numbers are not supported in v1"
        )
    if isinstance(value, list):
        for index, item in enumerate(value):
            check_json_value(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalError(f"{path}: object keys must be strings")
            check_json_value(item, f"{path}.{key}")
        return
    raise CanonicalError(f"{path}: unsupported value type {type(value).__name__}")


def canonical_bytes(value):
    """Return canonical JSON bytes for value."""
    check_json_value(value)
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def digest(value):
    """Return a prefixed SHA-256 digest of canonical JSON for value."""
    return "sha256:" + hashlib.sha256(canonical_bytes(value)).hexdigest()
