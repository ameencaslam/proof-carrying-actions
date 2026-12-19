//! Strict validators for v1 policies, actions and requests.

use crate::canonical::{check_json_value, CanonicalError};
use serde_json::{Map, Value};
use std::fmt;

pub const POLICY_SCHEMA: &str = "pca.policy.v1";
pub const ACTION_SCHEMA: &str = "pca.action.v1";
pub const REQUEST_SCHEMA: &str = "pca.request.v1";
pub const DECISION_SCHEMA: &str = "pca.decision.v1";
pub const ERROR_SCHEMA: &str = "pca.error.v1";

pub const EFFECTS: [&str; 3] = ["allow", "deny", "ask"];

pub const OPERATORS: [&str; 16] = [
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
];

/// Raised when a policy, action, context or request is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError(pub String);

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ValidationError {}

fn fail<T>(path: &str, message: &str) -> Result<T, ValidationError> {
    Err(ValidationError(format!("{path}: {message}")))
}

fn check_json(value: &Value) -> Result<(), ValidationError> {
    check_json_value(value).map_err(|CanonicalError(message)| ValidationError(message))
}

fn as_object<'a>(value: &'a Value, path: &str) -> Result<&'a Map<String, Value>, ValidationError> {
    value
        .as_object()
        .ok_or_else(|| ValidationError(format!("{path}: must be an object")))
}

fn check_keys(
    object: &Map<String, Value>,
    allowed: &[&str],
    required: &[&str],
    path: &str,
) -> Result<(), ValidationError> {
    let mut extra: Vec<&str> = object
        .keys()
        .map(String::as_str)
        .filter(|key| !allowed.contains(key))
        .collect();
    extra.sort_unstable();
    if !extra.is_empty() {
        return fail(path, &format!("unknown field(s): {}", extra.join(", ")));
    }
    for key in required {
        if !object.contains_key(*key) {
            return fail(path, &format!("missing required field '{key}'"));
        }
    }
    Ok(())
}

fn check_schema(
    object: &Map<String, Value>,
    expected: &str,
    path: &str,
) -> Result<(), ValidationError> {
    if object.get("schema").and_then(Value::as_str) != Some(expected) {
        return fail(path, &format!("schema must equal '{expected}'"));
    }
    Ok(())
}

fn check_nonempty_string(value: &Value, path: &str, max_len: usize) -> Result<(), ValidationError> {
    let Some(text) = value.as_str() else {
        return fail(path, "must be a string");
    };
    if text.trim().is_empty() {
        return fail(path, "must not be empty");
    }
    if text.chars().count() > max_len {
        return fail(path, &format!("must be at most {max_len} characters"));
    }
    Ok(())
}

fn is_rule_id(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    if text.len() > 80 {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '-')
}

fn is_field_path(text: &str) -> bool {
    text.split('.').all(|segment| {
        !segment.is_empty()
            && segment
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    })
}

fn validate_condition(condition: &Value, path: &str) -> Result<(), ValidationError> {
    check_json(condition)?;
    let Some(object) = condition.as_object() else {
        return Ok(());
    };
    if object.is_empty() {
        return fail(path, "condition object must not be empty");
    }
    for (op, expected) in object {
        if !OPERATORS.contains(&op.as_str()) {
            return fail(&format!("{path}.{op}"), &format!("unknown operator '{op}'"));
        }
        validate_operator(op, expected, &format!("{path}.{op}"))?;
    }
    Ok(())
}

fn validate_operator(op: &str, value: &Value, path: &str) -> Result<(), ValidationError> {
    match op {
        "eq" | "ne" | "contains" | "not_contains" => check_json(value),
        "in" | "not_in" | "contains_any" | "contains_all" => {
            if !value.is_array() {
                return fail(path, &format!("operator '{op}' requires a list"));
            }
            check_json(value)
        }
        "starts_with" | "ends_with" => {
            if !value.is_string() {
                return fail(path, &format!("operator '{op}' requires a string"));
            }
            Ok(())
        }
        "exists" => {
            if !value.is_boolean() {
                return fail(path, "operator 'exists' requires true or false");
            }
            Ok(())
        }
        "not" => validate_condition(value, path),
        "gt" | "gte" | "lt" | "lte" => {
            if !is_integer(value) {
                return fail(path, &format!("operator '{op}' requires an integer"));
            }
            Ok(())
        }
        _ => fail(path, &format!("unknown operator '{op}'")),
    }
}

fn is_integer(value: &Value) -> bool {
    match value {
        Value::Number(number) => !number.is_f64() && (number.is_i64() || number.is_u64()),
        _ => false,
    }
}

/// Validate a policy and return a result.
pub fn validate_policy(policy: &Value) -> Result<(), ValidationError> {
    check_json(policy)?;
    let object = as_object(policy, "$policy")?;
    check_keys(
        object,
        &["schema", "name", "description", "default", "rules"],
        &["schema", "default", "rules"],
        "$policy",
    )?;
    check_schema(object, POLICY_SCHEMA, "$policy")?;
    if let Some(name) = object.get("name") {
        check_nonempty_string(name, "$policy.name", 120)?;
    }
    if let Some(description) = object.get("description") {
        if !description.is_string() {
            return fail("$policy.description", "must be a string");
        }
    }
    let default = object.get("default").and_then(Value::as_str);
    if !default.is_some_and(|effect| EFFECTS.contains(&effect)) {
        return fail("$policy.default", "must be one of: allow, ask, deny");
    }
    let rules = object
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| ValidationError("$policy.rules: must be a list".to_string()))?;

    let mut seen_ids = std::collections::HashSet::new();
    for (index, rule) in rules.iter().enumerate() {
        let path = format!("$policy.rules[{index}]");
        let rule_object = as_object(rule, &path)?;
        check_keys(
            rule_object,
            &["id", "match", "effect", "reason"],
            &["id", "match", "effect", "reason"],
            &path,
        )?;
        let rule_id = rule_object
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ValidationError(format!(
                    "{path}.id: must match ^[A-Za-z0-9][A-Za-z0-9_.-]{{0,79}}$"
                ))
            })?;
        if !is_rule_id(rule_id) {
            return fail(
                &format!("{path}.id"),
                "must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$",
            );
        }
        if !seen_ids.insert(rule_id.to_string()) {
            return fail(
                &format!("{path}.id"),
                &format!("duplicate rule id '{rule_id}'"),
            );
        }
        let match_object = as_object(
            rule_object.get("match").ok_or_else(|| {
                ValidationError(format!("{path}: missing required field 'match'"))
            })?,
            &format!("{path}.match"),
        )?;
        for (field, condition) in match_object {
            if !is_field_path(field) {
                return fail(
                    &format!("{path}.match"),
                    &format!("invalid field path '{field}'"),
                );
            }
            validate_condition(condition, &format!("{path}.match.{field}"))?;
        }
        let effect = rule_object.get("effect").and_then(Value::as_str);
        if !effect.is_some_and(|effect| EFFECTS.contains(&effect)) {
            return fail(
                &format!("{path}.effect"),
                "must be one of: allow, ask, deny",
            );
        }
        let reason = rule_object
            .get("reason")
            .ok_or_else(|| ValidationError(format!("{path}: missing required field 'reason'")))?;
        check_nonempty_string(reason, &format!("{path}.reason"), 2000)?;
    }
    Ok(())
}

/// Validate an action and return a result.
pub fn validate_action(action: &Value) -> Result<(), ValidationError> {
    check_json(action)?;
    let object = as_object(action, "$action")?;
    check_keys(
        object,
        &["schema", "id", "kind", "target", "attributes", "metadata"],
        &["schema", "kind"],
        "$action",
    )?;
    check_schema(object, ACTION_SCHEMA, "$action")?;
    if let Some(id) = object.get("id") {
        check_nonempty_string(id, "$action.id", 200)?;
    }
    let kind = object
        .get("kind")
        .ok_or_else(|| ValidationError("$action: missing required field 'kind'".to_string()))?;
    check_nonempty_string(kind, "$action.kind", 200)?;
    if let Some(target) = object.get("target") {
        check_nonempty_string(target, "$action.target", 2000)?;
    }
    for key in ["attributes", "metadata"] {
        if let Some(value) = object.get(key) {
            if !value.is_object() {
                return fail(&format!("$action.{key}"), "must be an object");
            }
        }
    }
    Ok(())
}

/// Validate a host-supplied context object.
pub fn validate_context(context: &Value) -> Result<(), ValidationError> {
    check_json(context)?;
    if !context.is_object() {
        return fail("$context", "must be an object");
    }
    Ok(())
}

/// Validate a request.
pub fn validate_request(request: &Value) -> Result<(), ValidationError> {
    check_json(request)?;
    let object = as_object(request, "$request")?;
    check_keys(
        object,
        &["schema", "action", "context"],
        &["schema", "action"],
        "$request",
    )?;
    check_schema(object, REQUEST_SCHEMA, "$request")?;
    let action = object
        .get("action")
        .ok_or_else(|| ValidationError("$request: missing required field 'action'".to_string()))?;
    validate_action(action)?;
    if let Some(context) = object.get("context") {
        validate_context(context)?;
    }
    Ok(())
}
