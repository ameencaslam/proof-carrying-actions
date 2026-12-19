"use strict";

const { CanonicalError, checkJsonValue, isPlainObject } = require("./canonical");

const POLICY_SCHEMA = "pca.policy.v1";
const ACTION_SCHEMA = "pca.action.v1";
const REQUEST_SCHEMA = "pca.request.v1";
const DECISION_SCHEMA = "pca.decision.v1";
const ERROR_SCHEMA = "pca.error.v1";
const EFFECTS = ["allow", "deny", "ask"];

const OPERATORS = new Set([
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
]);

const RULE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/;
const FIELD_RE = /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/;

class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = "ValidationError";
  }
}

function fail(path, message) {
  throw new ValidationError(`${path}: ${message}`);
}

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function checkJson(value) {
  try {
    checkJsonValue(value);
  } catch (error) {
    if (error instanceof CanonicalError) {
      throw new ValidationError(error.message);
    }
    throw error;
  }
}

function checkObject(value, path) {
  if (!isPlainObject(value)) {
    fail(path, "must be an object");
  }
}

function checkKeys(value, allowed, required, path) {
  checkObject(value, path);
  const allowedSet = new Set(allowed);
  const extra = Object.keys(value)
    .filter((key) => !allowedSet.has(key))
    .sort();
  if (extra.length > 0) {
    fail(path, "unknown field(s): " + extra.join(", "));
  }
  for (const key of required) {
    if (!hasOwn(value, key)) {
      fail(path, `missing required field '${key}'`);
    }
  }
}

function checkSchema(value, expected, path) {
  if (value.schema !== expected) {
    fail(path, `schema must equal '${expected}'`);
  }
}

function checkNonemptyString(value, path, maxLength = 10000) {
  if (typeof value !== "string") {
    fail(path, "must be a string");
  }
  if (value.trim().length === 0) {
    fail(path, "must not be empty");
  }
  if (Array.from(value).length > maxLength) {
    fail(path, `must be at most ${maxLength} characters`);
  }
}

function validateOperator(op, value, path) {
  if (["eq", "ne", "contains", "not_contains"].includes(op)) {
    checkJson(value);
    return;
  }
  if (["in", "not_in", "contains_any", "contains_all"].includes(op)) {
    if (!Array.isArray(value)) {
      fail(path, `operator '${op}' requires a list`);
    }
    checkJson(value);
    return;
  }
  if (["starts_with", "ends_with"].includes(op)) {
    if (typeof value !== "string") {
      fail(path, `operator '${op}' requires a string`);
    }
    return;
  }
  if (op === "exists") {
    if (typeof value !== "boolean") {
      fail(path, "operator 'exists' requires true or false");
    }
    return;
  }
  if (op === "not") {
    validateCondition(value, path);
    return;
  }
  if (["gt", "gte", "lt", "lte"].includes(op)) {
    if (typeof value !== "number" || !Number.isInteger(value)) {
      fail(path, `operator '${op}' requires an integer`);
    }
    return;
  }
  fail(path, `unknown operator '${op}'`);
}

function validateCondition(condition, path) {
  checkJson(condition);
  if (!isPlainObject(condition)) {
    return;
  }
  if (Object.keys(condition).length === 0) {
    fail(path, "condition object must not be empty");
  }
  for (const [op, value] of Object.entries(condition)) {
    if (!OPERATORS.has(op)) {
      fail(`${path}.${op}`, `unknown operator '${op}'`);
    }
    validateOperator(op, value, `${path}.${op}`);
  }
}

function validatePolicy(policy) {
  checkJson(policy);
  checkKeys(
    policy,
    ["schema", "name", "description", "default", "rules"],
    ["schema", "default", "rules"],
    "$policy"
  );
  checkSchema(policy, POLICY_SCHEMA, "$policy");
  if (hasOwn(policy, "name")) {
    checkNonemptyString(policy.name, "$policy.name", 120);
  }
  if (hasOwn(policy, "description") && typeof policy.description !== "string") {
    fail("$policy.description", "must be a string");
  }
  if (!EFFECTS.includes(policy.default)) {
    fail("$policy.default", "must be one of: allow, ask, deny");
  }
  if (!Array.isArray(policy.rules)) {
    fail("$policy.rules", "must be a list");
  }

  const seenIds = new Set();
  policy.rules.forEach((rule, index) => {
    const path = `$policy.rules[${index}]`;
    checkKeys(
      rule,
      ["id", "match", "effect", "reason"],
      ["id", "match", "effect", "reason"],
      path
    );
    const ruleId = rule.id;
    if (typeof ruleId !== "string" || !RULE_ID_RE.test(ruleId)) {
      fail(`${path}.id`, "must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$");
    }
    if (seenIds.has(ruleId)) {
      fail(`${path}.id`, `duplicate rule id '${ruleId}'`);
    }
    seenIds.add(ruleId);
    checkObject(rule.match, `${path}.match`);
    for (const [field, condition] of Object.entries(rule.match)) {
      if (typeof field !== "string" || !FIELD_RE.test(field)) {
        fail(`${path}.match`, `invalid field path '${field}'`);
      }
      validateCondition(condition, `${path}.match.${field}`);
    }
    if (!EFFECTS.includes(rule.effect)) {
      fail(`${path}.effect`, "must be one of: allow, ask, deny");
    }
    checkNonemptyString(rule.reason, `${path}.reason`, 2000);
  });
  return policy;
}

function validateAction(action) {
  checkJson(action);
  checkKeys(
    action,
    ["schema", "id", "kind", "target", "attributes", "metadata"],
    ["schema", "kind"],
    "$action"
  );
  checkSchema(action, ACTION_SCHEMA, "$action");
  if (hasOwn(action, "id")) {
    checkNonemptyString(action.id, "$action.id", 200);
  }
  checkNonemptyString(action.kind, "$action.kind", 200);
  if (hasOwn(action, "target")) {
    checkNonemptyString(action.target, "$action.target", 2000);
  }
  if (hasOwn(action, "attributes")) {
    checkObject(action.attributes, "$action.attributes");
  }
  if (hasOwn(action, "metadata")) {
    checkObject(action.metadata, "$action.metadata");
  }
  return action;
}

function validateContext(context) {
  checkJson(context);
  checkObject(context, "$context");
  return context;
}

function validateRequest(request) {
  checkJson(request);
  checkKeys(
    request,
    ["schema", "action", "context"],
    ["schema", "action"],
    "$request"
  );
  checkSchema(request, REQUEST_SCHEMA, "$request");
  validateAction(request.action);
  if (hasOwn(request, "context")) {
    validateContext(request.context);
  }
  return request;
}

module.exports = {
  ACTION_SCHEMA,
  DECISION_SCHEMA,
  EFFECTS,
  ERROR_SCHEMA,
  OPERATORS,
  POLICY_SCHEMA,
  REQUEST_SCHEMA,
  ValidationError,
  validateAction,
  validateContext,
  validatePolicy,
  validateRequest,
};
