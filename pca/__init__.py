"""Proof-Carrying Actions: a portable decision gate for AI agent actions."""

from .engine import decide
from .ledger import append_receipt, verify_ledger
from .schema import (
    ACTION_SCHEMA,
    DECISION_SCHEMA,
    POLICY_SCHEMA,
    REQUEST_SCHEMA,
    ValidationError,
    validate_action,
    validate_context,
    validate_policy,
    validate_request,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ACTION_SCHEMA",
    "DECISION_SCHEMA",
    "POLICY_SCHEMA",
    "REQUEST_SCHEMA",
    "ValidationError",
    "append_receipt",
    "decide",
    "validate_action",
    "validate_context",
    "validate_policy",
    "validate_request",
    "verify_ledger",
]
