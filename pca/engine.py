"""Pure, deterministic decision engine for Proof-Carrying Actions."""

from .canonical import digest
from .schema import (
    DECISION_SCHEMA,
    ValidationError,
    validate_action,
    validate_context,
    validate_policy,
)

TIE_ORDER = ("deny", "ask", "allow")


def _json_equal(left, right):
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if set(left) != set(right):
            return False
        return all(_json_equal(left[key], right[key]) for key in left)
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        return all(_json_equal(a, b) for a, b in zip(left, right))
    return left == right


def _lookup(root, field):
    current = root
    for segment in field.split("."):
        if not isinstance(current, dict) or segment not in current:
            return False, None
        current = current[segment]
    return True, current


def _match_operator(found, value, op, expected):
    if op == "not":
        return not _condition_matches(found, value, expected)
    if op == "exists":
        return found is expected
    if not found:
        return False
    if op == "eq":
        return _json_equal(value, expected)
    if op == "ne":
        return not _json_equal(value, expected)
    if op == "in":
        return any(_json_equal(value, item) for item in expected)
    if op == "not_in":
        return not any(_json_equal(value, item) for item in expected)
    if op in ("contains", "not_contains"):
        result = _contains(value, expected)
        return not result if op == "not_contains" else result
    if op in ("contains_any", "contains_all"):
        return _contains_many(value, expected, require_all=(op == "contains_all"))
    if op == "starts_with":
        return isinstance(value, str) and value.startswith(expected)
    if op == "ends_with":
        return isinstance(value, str) and value.endswith(expected)
    if op in ("gt", "gte", "lt", "lte"):
        if not isinstance(value, int) or isinstance(value, bool):
            return False
        if op == "gt":
            return value > expected
        if op == "gte":
            return value >= expected
        if op == "lt":
            return value < expected
        return value <= expected
    raise ValidationError(f"unsupported operator '{op}'")


def _contains(value, expected):
    if isinstance(value, str):
        return isinstance(expected, str) and expected in value
    if isinstance(value, list):
        return any(_json_equal(item, expected) for item in value)
    return False


def _contains_many(value, expected, require_all):
    if isinstance(value, str):
        checks = [isinstance(item, str) and item in value for item in expected]
        return all(checks) if require_all else any(checks)
    if isinstance(value, list):
        checks = [any(_json_equal(item, needle) for item in value) for needle in expected]
        return all(checks) if require_all else any(checks)
    return False


def _condition_matches(found, value, condition):
    if isinstance(condition, dict):
        return all(
            _match_operator(found, value, op, expected)
            for op, expected in condition.items()
        )
    return found and _json_equal(value, condition)


def _rule_matches(rule, root):
    for field, condition in rule["match"].items():
        found, value = _lookup(root, field)
        if not _condition_matches(found, value, condition):
            return False
    return True


def decide(policy, action, context=None):
    """Return a deterministic decision for policy, action and host context."""
    if context is None:
        context = {}
    validate_policy(policy)
    validate_action(action)
    validate_context(context)

    root = dict(action)
    root["context"] = context

    matched = [rule for rule in policy["rules"] if _rule_matches(rule, root)]
    matched_ids = sorted(rule["id"] for rule in matched)

    effects = {rule["effect"] for rule in matched}
    for effect in TIE_ORDER:
        if effect in effects:
            chosen_effect = effect
            break
    else:
        chosen_effect = policy["default"]

    if matched:
        candidates = sorted(
            (rule for rule in matched if rule["effect"] == chosen_effect),
            key=lambda rule: rule["id"],
        )
        winning_rule = candidates[0]["id"]
        reason = candidates[0]["reason"]
    else:
        winning_rule = None
        reason = "no rule matched; default effect applied"

    policy_digest = digest(policy)
    action_digest = digest(action)
    context_digest = digest(context)

    approval_request = None
    if chosen_effect == "ask":
        approval_request = digest(
            {
                "schema": "pca.approval.v1",
                "action": action_digest,
                "context": context_digest,
                "policy": policy_digest,
            }
        )

    return {
        "schema": DECISION_SCHEMA,
        "effect": chosen_effect,
        "reason": reason,
        "rule": winning_rule,
        "matched_rules": matched_ids,
        "policy": {"name": policy.get("name", "unnamed"), "digest": policy_digest},
        "action": {"digest": action_digest},
        "context": {"digest": context_digest},
        "approval_request": approval_request,
    }
