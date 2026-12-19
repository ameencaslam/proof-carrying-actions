//! Pure, deterministic decision engine for Proof-Carrying Actions.

use crate::canonical::digest;
use crate::schema::{
    validate_action, validate_context, validate_policy, ValidationError, DECISION_SCHEMA,
};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

const TIE_ORDER: [&str; 3] = ["deny", "ask", "allow"];
const DEFAULT_REASON: &str = "no rule matched; default effect applied";

fn json_equal(left: &Value, right: &Value) -> bool {
    left == right
}

fn lookup<'a>(action: &'a Value, context: &'a Value, field: &str) -> Option<&'a Value> {
    let mut segments = field.split('.');
    let first = segments.next()?;
    let mut current = if first == "context" {
        context
    } else {
        action.as_object()?.get(first)?
    };
    for segment in segments {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

fn integer_value(value: &Value) -> Option<i128> {
    let number = value.as_number()?;
    if number.is_f64() {
        return None;
    }
    if let Some(value) = number.as_i64() {
        Some(value as i128)
    } else {
        number.as_u64().map(|value| value as i128)
    }
}

fn contains(value: &Value, expected: &Value) -> bool {
    match value {
        Value::String(text) => expected
            .as_str()
            .is_some_and(|needle| text.contains(needle)),
        Value::Array(items) => items.iter().any(|item| json_equal(item, expected)),
        _ => false,
    }
}

fn contains_many(value: &Value, expected: &[Value], require_all: bool) -> bool {
    match value {
        Value::String(text) => {
            let checks: Vec<bool> = expected
                .iter()
                .map(|item| item.as_str().is_some_and(|needle| text.contains(needle)))
                .collect();
            if require_all {
                checks.into_iter().all(|check| check)
            } else {
                checks.into_iter().any(|check| check)
            }
        }
        Value::Array(items) => {
            let checks: Vec<bool> = expected
                .iter()
                .map(|needle| items.iter().any(|item| json_equal(item, needle)))
                .collect();
            if require_all {
                checks.into_iter().all(|check| check)
            } else {
                checks.into_iter().any(|check| check)
            }
        }
        _ => false,
    }
}

fn match_operator(found: bool, value: Option<&Value>, op: &str, expected: &Value) -> bool {
    if op == "not" {
        return !condition_matches(found, value, expected);
    }
    if op == "exists" {
        return found == expected.as_bool().unwrap_or(false);
    }
    let Some(value) = value.filter(|_| found) else {
        return false;
    };
    match op {
        "eq" => json_equal(value, expected),
        "ne" => !json_equal(value, expected),
        "in" => expected
            .as_array()
            .is_some_and(|items| items.iter().any(|item| json_equal(value, item))),
        "not_in" => expected
            .as_array()
            .is_some_and(|items| !items.iter().any(|item| json_equal(value, item))),
        "contains" => contains(value, expected),
        "not_contains" => !contains(value, expected),
        "contains_any" => expected
            .as_array()
            .is_some_and(|items| contains_many(value, items, false)),
        "contains_all" => expected
            .as_array()
            .is_some_and(|items| contains_many(value, items, true)),
        "starts_with" => value.as_str().is_some_and(|text| {
            expected
                .as_str()
                .is_some_and(|prefix| text.starts_with(prefix))
        }),
        "ends_with" => value.as_str().is_some_and(|text| {
            expected
                .as_str()
                .is_some_and(|suffix| text.ends_with(suffix))
        }),
        "gt" | "gte" | "lt" | "lte" => {
            let Some(left) = integer_value(value) else {
                return false;
            };
            let Some(right) = integer_value(expected) else {
                return false;
            };
            match op {
                "gt" => left > right,
                "gte" => left >= right,
                "lt" => left < right,
                _ => left <= right,
            }
        }
        _ => false,
    }
}

fn condition_matches(found: bool, value: Option<&Value>, condition: &Value) -> bool {
    if let Some(operators) = condition.as_object() {
        return operators
            .iter()
            .all(|(op, expected)| match_operator(found, value, op, expected));
    }
    found && value.is_some_and(|value| json_equal(value, condition))
}

fn rule_matches(rule: &Map<String, Value>, action: &Value, context: &Value) -> bool {
    let Some(conditions) = rule.get("match").and_then(Value::as_object) else {
        return false;
    };
    for (field, condition) in conditions {
        let value = lookup(action, context, field);
        let found = value.is_some();
        if !condition_matches(found, value, condition) {
            return false;
        }
    }
    true
}

/// Return a deterministic decision for policy, action and host context.
pub fn decide(
    policy: &Value,
    action: &Value,
    context: Option<&Value>,
) -> Result<Value, ValidationError> {
    validate_policy(policy)?;
    validate_action(action)?;
    let default_context = Value::Object(Map::new());
    let context = context.unwrap_or(&default_context);
    validate_context(context)?;
    decide_validated(policy, action, context)
}

/// Decide using inputs that the caller has already validated.
pub(crate) fn decide_validated(
    policy: &Value,
    action: &Value,
    context: &Value,
) -> Result<Value, ValidationError> {
    let rules = policy["rules"]
        .as_array()
        .expect("validated policy has a rules array");
    let mut matched: Vec<(&Map<String, Value>, String, String, String)> = Vec::new();
    for rule in rules {
        let Some(object) = rule.as_object() else {
            continue;
        };
        if rule_matches(object, action, context) {
            let id = object["id"].as_str().unwrap_or_default().to_string();
            let effect = object["effect"].as_str().unwrap_or_default().to_string();
            let reason = object["reason"].as_str().unwrap_or_default().to_string();
            matched.push((object, id, effect, reason));
        }
    }

    let mut matched_ids: Vec<String> = matched.iter().map(|(_, id, _, _)| id.clone()).collect();
    matched_ids.sort();

    let effects: BTreeSet<&str> = matched
        .iter()
        .map(|(_, _, effect, _)| effect.as_str())
        .collect();
    let mut chosen_effect: &str = policy["default"]
        .as_str()
        .expect("validated default is a string");
    for effect in TIE_ORDER {
        if effects.contains(effect) {
            chosen_effect = effect;
            break;
        }
    }

    let (winning_rule, reason) = if matched.is_empty() {
        (None, DEFAULT_REASON.to_string())
    } else {
        let mut candidates: Vec<&(&Map<String, Value>, String, String, String)> = matched
            .iter()
            .filter(|(_, _, effect, _)| effect == chosen_effect)
            .collect();
        candidates.sort_by(|left, right| left.1.cmp(&right.1));
        let winner = candidates[0];
        (Some(winner.1.clone()), winner.3.clone())
    };

    let policy_digest = digest(policy).map_err(|error| ValidationError(error.0))?;
    let action_digest = digest(action).map_err(|error| ValidationError(error.0))?;
    let context_digest = digest(context).map_err(|error| ValidationError(error.0))?;

    let approval_request = if chosen_effect == "ask" {
        let mut binding = Map::new();
        binding.insert(
            "schema".to_string(),
            Value::String("pca.approval.v1".to_string()),
        );
        binding.insert("action".to_string(), Value::String(action_digest.clone()));
        binding.insert("context".to_string(), Value::String(context_digest.clone()));
        binding.insert("policy".to_string(), Value::String(policy_digest.clone()));
        Some(digest(&Value::Object(binding)).map_err(|error| ValidationError(error.0))?)
    } else {
        None
    };

    let mut policy_meta = Map::new();
    policy_meta.insert(
        "name".to_string(),
        policy
            .get("name")
            .cloned()
            .unwrap_or_else(|| Value::String("unnamed".to_string())),
    );
    policy_meta.insert("digest".to_string(), Value::String(policy_digest));

    let mut action_meta = Map::new();
    action_meta.insert("digest".to_string(), Value::String(action_digest));

    let mut context_meta = Map::new();
    context_meta.insert("digest".to_string(), Value::String(context_digest));

    let mut decision = Map::new();
    decision.insert(
        "schema".to_string(),
        Value::String(DECISION_SCHEMA.to_string()),
    );
    decision.insert(
        "effect".to_string(),
        Value::String(chosen_effect.to_string()),
    );
    decision.insert("reason".to_string(), Value::String(reason));
    decision.insert(
        "rule".to_string(),
        winning_rule.map(Value::String).unwrap_or(Value::Null),
    );
    decision.insert(
        "matched_rules".to_string(),
        Value::Array(matched_ids.into_iter().map(Value::String).collect()),
    );
    decision.insert("policy".to_string(), Value::Object(policy_meta));
    decision.insert("action".to_string(), Value::Object(action_meta));
    decision.insert("context".to_string(), Value::Object(context_meta));
    decision.insert(
        "approval_request".to_string(),
        approval_request.map(Value::String).unwrap_or(Value::Null),
    );
    Ok(Value::Object(decision))
}
