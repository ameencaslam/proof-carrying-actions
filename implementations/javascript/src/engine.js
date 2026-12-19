"use strict";

const { compareCodePoints, digest, isPlainObject } = require("./canonical");
const {
  DECISION_SCHEMA,
  ValidationError,
  validateAction,
  validateContext,
  validatePolicy,
} = require("./schema");

const TIE_ORDER = ["deny", "ask", "allow"];

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function jsonEqual(left, right) {
  if (left === null || right === null) {
    return left === right;
  }
  if (typeof left !== typeof right) {
    return false;
  }
  if (typeof left !== "object") {
    return left === right;
  }
  const leftArray = Array.isArray(left);
  const rightArray = Array.isArray(right);
  if (leftArray || rightArray) {
    if (!leftArray || !rightArray || left.length !== right.length) {
      return false;
    }
    return left.every((item, index) => jsonEqual(item, right[index]));
  }
  const leftKeys = Object.keys(left);
  const rightKeys = Object.keys(right);
  if (leftKeys.length !== rightKeys.length) {
    return false;
  }
  return leftKeys.every((key) => hasOwn(right, key) && jsonEqual(left[key], right[key]));
}

function lookup(root, field) {
  let current = root;
  for (const segment of field.split(".")) {
    if (!isPlainObject(current) || !hasOwn(current, segment)) {
      return { found: false, value: undefined };
    }
    current = current[segment];
  }
  return { found: true, value: current };
}

function contains(value, expected) {
  if (typeof value === "string") {
    return typeof expected === "string" && value.includes(expected);
  }
  if (Array.isArray(value)) {
    return value.some((item) => jsonEqual(item, expected));
  }
  return false;
}

function containsMany(value, expected, requireAll) {
  if (typeof value === "string") {
    const checks = expected.map((item) => typeof item === "string" && value.includes(item));
    return requireAll ? checks.every(Boolean) : checks.some(Boolean);
  }
  if (Array.isArray(value)) {
    const checks = expected.map((needle) => value.some((item) => jsonEqual(item, needle)));
    return requireAll ? checks.every(Boolean) : checks.some(Boolean);
  }
  return false;
}

function matchOperator(found, value, op, expected) {
  if (op === "not") {
    return !conditionMatches(found, value, expected);
  }
  if (op === "exists") {
    return found === expected;
  }
  if (!found) {
    return false;
  }
  if (op === "eq") {
    return jsonEqual(value, expected);
  }
  if (op === "ne") {
    return !jsonEqual(value, expected);
  }
  if (op === "in") {
    return expected.some((item) => jsonEqual(value, item));
  }
  if (op === "not_in") {
    return !expected.some((item) => jsonEqual(value, item));
  }
  if (op === "contains" || op === "not_contains") {
    const result = contains(value, expected);
    return op === "not_contains" ? !result : result;
  }
  if (op === "contains_any" || op === "contains_all") {
    return containsMany(value, expected, op === "contains_all");
  }
  if (op === "starts_with") {
    return typeof value === "string" && value.startsWith(expected);
  }
  if (op === "ends_with") {
    return typeof value === "string" && value.endsWith(expected);
  }
  if (["gt", "gte", "lt", "lte"].includes(op)) {
    if (typeof value !== "number" || !Number.isInteger(value)) {
      return false;
    }
    if (op === "gt") return value > expected;
    if (op === "gte") return value >= expected;
    if (op === "lt") return value < expected;
    return value <= expected;
  }
  throw new ValidationError(`unsupported operator '${op}'`);
}

function conditionMatches(found, value, condition) {
  if (isPlainObject(condition)) {
    return Object.entries(condition).every(([op, expected]) =>
      matchOperator(found, value, op, expected)
    );
  }
  return found && jsonEqual(value, condition);
}

function ruleMatches(rule, root) {
  return Object.entries(rule.match).every(([field, condition]) => {
    const { found, value } = lookup(root, field);
    return conditionMatches(found, value, condition);
  });
}

function decide(policy, action, context) {
  if (context === undefined || context === null) {
    context = {};
  }
  validatePolicy(policy);
  validateAction(action);
  validateContext(context);

  const root = { ...action, context };
  const matched = policy.rules.filter((rule) => ruleMatches(rule, root));
  const matchedIds = matched.map((rule) => rule.id).sort(compareCodePoints);

  const effects = new Set(matched.map((rule) => rule.effect));
  let chosenEffect = policy.default;
  for (const effect of TIE_ORDER) {
    if (effects.has(effect)) {
      chosenEffect = effect;
      break;
    }
  }

  let winningRule = null;
  let reason = "no rule matched; default effect applied";
  if (matched.length > 0) {
    const candidates = matched
      .filter((rule) => rule.effect === chosenEffect)
      .sort((left, right) => compareCodePoints(left.id, right.id));
    winningRule = candidates[0].id;
    reason = candidates[0].reason;
  }

  const policyDigest = digest(policy);
  const actionDigest = digest(action);
  const contextDigest = digest(context);
  let approvalRequest = null;
  if (chosenEffect === "ask") {
    approvalRequest = digest({
      schema: "pca.approval.v1",
      action: actionDigest,
      context: contextDigest,
      policy: policyDigest,
    });
  }

  return {
    schema: DECISION_SCHEMA,
    effect: chosenEffect,
    reason,
    rule: winningRule,
    matched_rules: matchedIds,
    policy: { name: hasOwn(policy, "name") ? policy.name : "unnamed", digest: policyDigest },
    action: { digest: actionDigest },
    context: { digest: contextDigest },
    approval_request: approvalRequest,
  };
}

module.exports = { decide };
