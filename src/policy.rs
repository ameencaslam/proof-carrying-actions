//! Reusable validated policy wrapper for hot-path hosts.

use crate::engine::decide_validated;
use crate::schema::{validate_action, validate_context, validate_policy, ValidationError};
use serde_json::{Map, Value};

/// A policy that has been validated once and can decide many actions.
///
/// Hosts that make many decisions against one policy should load it into a
/// `Policy` and call [`Policy::decide`] on each action. The free function
/// [`crate::engine::decide`] validates the policy on every call, which is fine
/// for one-shot checks and CLI use.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    value: Value,
}

impl Policy {
    /// Validate a policy value and keep it for repeated decisions.
    pub fn new(value: Value) -> Result<Self, ValidationError> {
        validate_policy(&value)?;
        Ok(Self { value })
    }

    /// Return the validated policy as a JSON value.
    pub fn as_value(&self) -> &Value {
        &self.value
    }

    /// Consume the wrapper and return the policy value.
    pub fn into_value(self) -> Value {
        self.value
    }

    /// Validate the action and context, then return a deterministic decision.
    ///
    /// The policy was validated when this value was created. Its rules, default
    /// and digest inputs cannot change through this API because the policy is
    /// owned by the wrapper.
    pub fn decide(
        &self,
        action: &Value,
        context: Option<&Value>,
    ) -> Result<Value, ValidationError> {
        validate_action(action)?;
        let default_context = Value::Object(Map::new());
        let context = context.unwrap_or(&default_context);
        validate_context(context)?;
        decide_validated(&self.value, action, context)
    }

    /// Decide after the caller has already validated the action and context.
    pub(crate) fn decide_validated(
        &self,
        action: &Value,
        context: &Value,
    ) -> Result<Value, ValidationError> {
        decide_validated(&self.value, action, context)
    }
}
