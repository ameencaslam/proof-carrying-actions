"""Host-side signed checkpoint and approval helpers.

These helpers sit outside the pure decision core. They use canonical JSON,
Ed25519 signatures, explicit time and caller-owned trusted keys. They do not
load keys, read the clock, write files or keep replay state.
"""

import base64
import binascii
import math
import re
from datetime import datetime, timedelta, timezone

from . import ed25519
from .canonical import CanonicalError, canonical_bytes
from .engine import decide
from .ledger import LedgerError, verify_ledger_hashes

CHECKPOINT_SCHEMA = "pca.checkpoint.v1"
SIGNED_CHECKPOINT_SCHEMA = "pca.signed_checkpoint.v1"
APPROVAL_RECORD_SCHEMA = "pca.approval_record.v1"
SIGNED_APPROVAL_SCHEMA = "pca.signed_approval.v1"
ALGORITHM = "ed25519"
_SIGNATURE_PREFIX = "base64url:"
_CHECKPOINT_DOMAIN = b"pca.signed_checkpoint.v1\n"
_APPROVAL_DOMAIN = b"pca.signed_approval.v1\n"
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
MAX_SKEW_SECONDS = 86_400


class SignedRecordError(ValueError):
    """Raised when a signed checkpoint or approval is invalid."""


def _require_string(value, name):
    if not isinstance(value, str) or not value:
        raise SignedRecordError(f"{name} must be a non-empty string")
    return value


def _require_int(value, name):
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise SignedRecordError(f"{name} must be a non-negative integer")
    return value


def _require_digest(value, name):
    if not isinstance(value, str) or not _DIGEST.fullmatch(value):
        raise SignedRecordError(f"{name} must be a sha256 digest")
    return value


def _parse_time(value, name):
    if not isinstance(value, str) or not value:
        raise SignedRecordError(f"{name} must be an RFC 3339 timestamp")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise SignedRecordError(f"{name} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise SignedRecordError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def encode_base64url(data):
    """Encode bytes as base64url without padding."""
    return _SIGNATURE_PREFIX + base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def decode_base64url(text, name="value"):
    """Decode a base64url string with the required prefix."""
    if not isinstance(text, str) or not text.startswith(_SIGNATURE_PREFIX):
        raise SignedRecordError(f"{name} must start with {_SIGNATURE_PREFIX}")
    payload = text[len(_SIGNATURE_PREFIX):]
    if not payload or "=" in payload:
        raise SignedRecordError(f"{name} must be unpadded base64url")
    try:
        return base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
    except (ValueError, binascii.Error) as exc:
        raise SignedRecordError(f"{name} is not valid base64url") from exc


def encode_public_key(public):
    """Encode a 32-byte Ed25519 public key for a trusted-key map."""
    if not isinstance(public, (bytes, bytearray)) or len(public) != 32:
        raise SignedRecordError("Ed25519 public key must be 32 bytes")
    return encode_base64url(bytes(public))


def _trusted_key(value, key_id):
    if isinstance(value, (bytes, bytearray)):
        key = bytes(value)
    elif isinstance(value, dict):
        key = decode_base64url(value.get("public_key"), f"trusted key {key_id}")
    else:
        key = decode_base64url(value, f"trusted key {key_id}")
    if len(key) != 32:
        raise SignedRecordError(f"trusted key {key_id} must be 32 bytes")
    return key


def _key_from_map(trusted_keys, key_id):
    _require_string(key_id, "key_id")
    if not isinstance(trusted_keys, dict) or key_id not in trusted_keys:
        raise SignedRecordError(f"unknown key_id '{key_id}'")
    return _trusted_key(trusted_keys[key_id], key_id)


def _sign_envelope(body, schema, key_id, seed, domain, validator):
    _require_string(key_id, "key_id")
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise SignedRecordError("Ed25519 seed must be 32 bytes")
    validator(body)
    try:
        signature = ed25519.sign(bytes(seed), domain + canonical_bytes(body))
    except (CanonicalError, ValueError) as exc:
        raise SignedRecordError(str(exc)) from exc
    return {
        "schema": schema,
        "body": body,
        "alg": ALGORITHM,
        "key_id": key_id,
        "sig": encode_base64url(signature),
    }


def _verify_envelope(envelope, schema, trusted_keys, domain, validator, key_match=None):
    if not isinstance(envelope, dict):
        raise SignedRecordError("signed record must be an object")
    if set(envelope) != {"schema", "body", "alg", "key_id", "sig"}:
        raise SignedRecordError("signed record has unexpected or missing fields")
    if envelope.get("schema") != schema:
        raise SignedRecordError(f"schema must be '{schema}'")
    if envelope.get("alg") != ALGORITHM:
        raise SignedRecordError(f"alg must be '{ALGORITHM}'")
    key_id = _require_string(envelope.get("key_id"), "key_id")
    body = envelope.get("body")
    validator(body)
    if key_match is not None and key_id != body.get(key_match):
        raise SignedRecordError(f"key_id must equal {key_match}")
    public = _key_from_map(trusted_keys, key_id)
    signature = decode_base64url(envelope.get("sig"), "sig")
    try:
        message = domain + canonical_bytes(body)
    except CanonicalError as exc:
        raise SignedRecordError(str(exc)) from exc
    if not ed25519.verify(public, message, signature):
        raise SignedRecordError("signature does not verify")
    return body


def _validate_checkpoint_body(body):
    if not isinstance(body, dict):
        raise SignedRecordError("checkpoint body must be an object")
    required = {"schema", "ledger", "seq", "count", "head", "issued_at"}
    if set(body) != required:
        raise SignedRecordError("checkpoint body has unexpected or missing fields")
    if body.get("schema") != CHECKPOINT_SCHEMA:
        raise SignedRecordError(f"checkpoint schema must be '{CHECKPOINT_SCHEMA}'")
    _require_string(body.get("ledger"), "ledger")
    seq = _require_int(body.get("seq"), "seq")
    count = _require_int(body.get("count"), "count")
    if seq != count:
        raise SignedRecordError("checkpoint count must equal seq")
    _require_digest(body.get("head"), "head")
    _parse_time(body.get("issued_at"), "issued_at")


def build_checkpoint_body(*, ledger, seq, head, issued_at, count=None):
    """Build and validate an unsigned checkpoint body."""
    body = {
        "schema": CHECKPOINT_SCHEMA,
        "ledger": ledger,
        "seq": seq,
        "count": seq if count is None else count,
        "head": head,
        "issued_at": issued_at,
    }
    _validate_checkpoint_body(body)
    return body


def sign_checkpoint(body, key_id, seed):
    """Sign a checkpoint body and return the envelope."""
    return _sign_envelope(
        body,
        SIGNED_CHECKPOINT_SCHEMA,
        key_id,
        seed,
        _CHECKPOINT_DOMAIN,
        _validate_checkpoint_body,
    )


def verify_signed_checkpoint(envelope, trusted_keys):
    """Verify a signed checkpoint envelope and return its body."""
    return _verify_envelope(
        envelope,
        SIGNED_CHECKPOINT_SCHEMA,
        trusted_keys,
        _CHECKPOINT_DOMAIN,
        _validate_checkpoint_body,
    )


def verify_checkpoints(ledger_path, checkpoints, trusted_keys, *, ledger_id, previous=None):
    """Verify signed checkpoints against a ledger and optional pinning state.

    ``checkpoints`` is an iterable of envelopes in chronological order.
    ``previous`` is an optional dict with the last trusted ``seq`` and ``head``.
    Returns the newest verified checkpoint body and ledger summary.
    """
    _require_string(ledger_id, "ledger_id")
    try:
        summary, hashes = verify_ledger_hashes(ledger_path)
    except LedgerError as exc:
        raise SignedRecordError(str(exc)) from exc

    pinned_seq = None
    pinned_head = None
    if previous is not None:
        if not isinstance(previous, dict):
            raise SignedRecordError("previous checkpoint must be an object")
        pinned_seq = _require_int(previous.get("seq"), "previous.seq")
        pinned_head = _require_digest(previous.get("head"), "previous.head")
        if pinned_seq > summary["count"]:
            raise SignedRecordError("ledger is shorter than the previous checkpoint")

    latest = None
    for envelope in checkpoints:
        body = verify_signed_checkpoint(envelope, trusted_keys)
        if body["ledger"] != ledger_id:
            raise SignedRecordError("checkpoint ledger does not match")
        if body["seq"] > summary["count"]:
            raise SignedRecordError("checkpoint seq is beyond the ledger")
        if body["head"] != hashes[body["seq"]]:
            raise SignedRecordError("checkpoint head does not match ledger")
        if latest is not None:
            if body["seq"] < latest["seq"]:
                raise SignedRecordError("checkpoint seq must increase")
            if body["seq"] == latest["seq"] and body["head"] != latest["head"]:
                raise SignedRecordError("checkpoint seq conflicts with an earlier head")
        if pinned_seq is not None:
            if body["seq"] < pinned_seq:
                raise SignedRecordError("checkpoint is older than pinned state")
            if body["seq"] == pinned_seq and body["head"] != pinned_head:
                raise SignedRecordError("checkpoint conflicts with pinned head")
        latest = body

    if latest is None:
        if pinned_seq is None:
            raise SignedRecordError("at least one checkpoint is required")
        if pinned_seq > summary["count"]:
            raise SignedRecordError("ledger is shorter than the previous checkpoint")
    return latest, summary


def _validate_approval_body(body):
    if not isinstance(body, dict):
        raise SignedRecordError("approval body must be an object")
    required = {
        "schema",
        "request",
        "approval_id",
        "approver_key_id",
        "granted_at",
        "expires_at",
        "single_use",
    }
    if set(body) != required:
        raise SignedRecordError("approval body has unexpected or missing fields")
    if body.get("schema") != APPROVAL_RECORD_SCHEMA:
        raise SignedRecordError(f"approval schema must be '{APPROVAL_RECORD_SCHEMA}'")
    _require_digest(body.get("request"), "request")
    _require_string(body.get("approval_id"), "approval_id")
    _require_string(body.get("approver_key_id"), "approver_key_id")
    granted = _parse_time(body.get("granted_at"), "granted_at")
    expires = _parse_time(body.get("expires_at"), "expires_at")
    if expires <= granted:
        raise SignedRecordError("expires_at must be after granted_at")
    if not isinstance(body.get("single_use"), bool):
        raise SignedRecordError("single_use must be a boolean")


def build_approval_body(
    *,
    request,
    approval_id,
    approver_key_id,
    granted_at,
    expires_at,
    single_use=True,
):
    """Build and validate an unsigned approval body."""
    body = {
        "schema": APPROVAL_RECORD_SCHEMA,
        "request": request,
        "approval_id": approval_id,
        "approver_key_id": approver_key_id,
        "granted_at": granted_at,
        "expires_at": expires_at,
        "single_use": single_use,
    }
    _validate_approval_body(body)
    return body


def sign_approval(body, key_id, seed):
    """Sign an approval body. key_id must equal body.approver_key_id."""
    _validate_approval_body(body)
    if key_id != body["approver_key_id"]:
        raise SignedRecordError("key_id must equal approver_key_id")
    return _sign_envelope(
        body,
        SIGNED_APPROVAL_SCHEMA,
        key_id,
        seed,
        _APPROVAL_DOMAIN,
        _validate_approval_body,
    )


def _as_utc(value, name):
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise SignedRecordError(f"{name} must include a timezone")
        return value.astimezone(timezone.utc)
    return _parse_time(value, name)


def verify_signed_approval(
    envelope,
    trusted_keys,
    *,
    now,
    allowed_skew_seconds=0,
):
    """Verify signature, key binding and time bounds on a signed approval."""
    if (
        not isinstance(allowed_skew_seconds, (int, float))
        or isinstance(allowed_skew_seconds, bool)
        or not math.isfinite(allowed_skew_seconds)
        or allowed_skew_seconds < 0
        or allowed_skew_seconds > MAX_SKEW_SECONDS
    ):
        raise SignedRecordError(
            "allowed_skew_seconds must be a finite number between 0 and 86400"
        )
    body = _verify_envelope(
        envelope,
        SIGNED_APPROVAL_SCHEMA,
        trusted_keys,
        _APPROVAL_DOMAIN,
        _validate_approval_body,
        key_match="approver_key_id",
    )
    current = _as_utc(now, "now")
    skew = timedelta(seconds=allowed_skew_seconds)
    granted = _parse_time(body["granted_at"], "granted_at")
    expires = _parse_time(body["expires_at"], "expires_at")
    if granted > current + skew:
        raise SignedRecordError("approval was granted in the future")
    if expires <= current + skew:
        raise SignedRecordError("approval has expired")
    return body


def verify_approval_for_decision(
    envelope,
    *,
    policy,
    action,
    context,
    trusted_keys,
    now,
    allowed_skew_seconds=0,
    consumed=None,
    authorize=None,
):
    """Verify an approval against a freshly recomputed ask decision.

    ``authorize`` is an optional host callback called with the approval body
    and decision. ``consumed`` is an optional collection of used approval ids;
    the host must still record single-use ids atomically with execution.
    Returns the approval body.
    """
    decision = decide(policy, action, context)
    if decision.get("effect") != "ask":
        raise SignedRecordError("decision effect is not ask")
    if not decision.get("approval_request"):
        raise SignedRecordError("decision has no approval_request")
    body = verify_signed_approval(
        envelope,
        trusted_keys,
        now=now,
        allowed_skew_seconds=allowed_skew_seconds,
    )
    if body["request"] != decision["approval_request"]:
        raise SignedRecordError("approval request does not match decision")
    if authorize is not None and not authorize(body, decision):
        raise SignedRecordError("approver key is not authorized")
    if body["single_use"] and consumed is not None and body["approval_id"] in consumed:
        raise SignedRecordError("approval was already consumed")
    return body
