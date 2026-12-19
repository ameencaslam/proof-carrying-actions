"""Strict validators for v1 policies, actions and requests."""

import re

from .canonical import CanonicalError, check_json_value

POLICY_SCHEMA = "pca.policy.v1"
ACTION_SCHEMA = "pca.action.v1"
REQUEST_SCHEMA = "pca.request.v1"
DECISION_SCHEMA = "pca.decision.v1"
ERROR_SCHEMA = "pca.error.v1"

EFFECTS = ("allow", "deny", "ask")

OPERATORS = {
    "eq",
    "ne",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "contains_any",
    "contains_all",
    "starts_with",
    "ends_with",
    "exists",
    "gt",
    "gte",
    "lt",
    "lte",
    "not",
}

_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$")


class ValidationError(ValueError):
    """Raised when a policy, action, context or request is invalid."""


def _fail(path, message):
    raise ValidationError(f"{path}: {message}")


def _check_json(value):
    try:
        check_json_value(value)
    except CanonicalError as exc:
        raise ValidationError(str(exc)) from exc


def _check_object(value, path):
    if not isinstance(value, dict):
        _fail(path, "must be an object")


def _check_keys(value, allowed, required, path):
    _check_object(value, path)
    extra = sorted(set(value) - set(allowed))
    if extra:
        _fail(path, "unknown field(s): " + ", ".join(extra))
    for key in required:
        if key not in value:
            _fail(path, f"missing required field '{key}'")


def _check_schema(value, expected, path):
    if value.get("schema") != expected:
        _fail(path, f"schema must equal '{expected}'")


def _check_nonempty_string(value, path, max_len=10000):
    if not isinstance(value, str):
        _fail(path, "must be a string")
    if not value.strip():
        _fail(path, "must not be empty")
    if len(value) > max_len:
        _fail(path, f"must be at most {max_len} characters")


def _check_condition_value(value, path):
    _check_json(value)


def _validate_operator(op, value, path):
    if op in ("eq", "ne", "contains", "not_contains"):
        _check_condition_value(value, path)
        return
    if op in ("in", "not_in", "contains_any", "contains_all"):
        if not isinstance(value, list):
            _fail(path, f"operator '{op}' requires a list")
        _check_condition_value(value, path)
        return
    if op in ("starts_with", "ends_with"):
        if not isinstance(value, str):
            _fail(path, f"operator '{op}' requires a string")
        return
    if op == "exists":
        if not isinstance(value, bool):
            _fail(path, "operator 'exists' requires true or false")
        return
    if op == "not":
        _validate_condition(value, path)
        return
    if op in ("gt", "gte", "lt", "lte"):
        if not isinstance(value, int) or isinstance(value, bool):
            _fail(path, f"operator '{op}' requires an integer")
        return
    _fail(path, f"unknown operator '{op}'")


def _validate_condition(condition, path):
    _check_json(condition)
    if not isinstance(condition, dict):
        return
    if not condition:
        _fail(path, "condition object must not be empty")
    for op, value in condition.items():
        if op not in OPERATORS:
            _fail(f"{path}.{op}", f"unknown operator '{op}'")
        _validate_operator(op, value, f"{path}.{op}")


def validate_policy(policy):
    """Validate a policy in place and return it."""
    _check_json(policy)
    _check_keys(
        policy,
        ("schema", "name", "description", "default", "rules"),
        ("schema", "default", "rules"),
        "$policy",
    )
    _check_schema(policy, POLICY_SCHEMA, "$policy")
    if "name" in policy:
        _check_nonempty_string(policy["name"], "$policy.name", 120)
    if "description" in policy:
        if not isinstance(policy["description"], str):
            _fail("$policy.description", "must be a string")
    if policy["default"] not in EFFECTS:
        _fail("$policy.default", "must be one of: allow, ask, deny")
    if not isinstance(policy["rules"], list):
        _fail("$policy.rules", "must be a list")

    seen_ids = set()
    for index, rule in enumerate(policy["rules"]):
        path = f"$policy.rules[{index}]"
        _check_keys(rule, ("id", "match", "effect", "reason"), ("id", "match", "effect", "reason"), path)
        rule_id = rule["id"]
        if not isinstance(rule_id, str) or not _RULE_ID_RE.fullmatch(rule_id):
            _fail(f"{path}.id", "must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
        if rule_id in seen_ids:
            _fail(f"{path}.id", f"duplicate rule id '{rule_id}'")
        seen_ids.add(rule_id)
        _check_object(rule["match"], f"{path}.match")
        for field, condition in rule["match"].items():
            if not isinstance(field, str) or not _FIELD_RE.fullmatch(field):
                _fail(f"{path}.match", f"invalid field path '{field}'")
            _validate_condition(condition, f"{path}.match.{field}")
        if rule["effect"] not in EFFECTS:
            _fail(f"{path}.effect", "must be one of: allow, ask, deny")
        _check_nonempty_string(rule["reason"], f"{path}.reason", 2000)
    return policy


def validate_action(action):
    """Validate an action in place and return it."""
    _check_json(action)
    _check_keys(
        action,
        ("schema", "id", "kind", "target", "attributes", "metadata"),
        ("schema", "kind"),
        "$action",
    )
    _check_schema(action, ACTION_SCHEMA, "$action")
    if "id" in action:
        _check_nonempty_string(action["id"], "$action.id", 200)
    _check_nonempty_string(action["kind"], "$action.kind", 200)
    if "target" in action:
        _check_nonempty_string(action["target"], "$action.target", 2000)
    if "attributes" in action:
        _check_object(action["attributes"], "$action.attributes")
    if "metadata" in action:
        _check_object(action["metadata"], "$action.metadata")
    return action


def validate_context(context):
    """Validate a host-supplied context object and return it."""
    _check_json(context)
    _check_object(context, "$context")
    return context


def validate_request(request):
    """Validate a request and return it."""
    _check_json(request)
    _check_keys(request, ("schema", "action", "context"), ("schema", "action"), "$request")
    _check_schema(request, REQUEST_SCHEMA, "$request")
    validate_action(request["action"])
    if "context" in request:
        validate_context(request["context"])
    return request
