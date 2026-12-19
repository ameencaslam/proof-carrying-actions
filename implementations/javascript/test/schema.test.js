"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const {
  ACTION_SCHEMA,
  POLICY_SCHEMA,
  ValidationError,
  validateAction,
  validateContext,
  validatePolicy,
  validateRequest,
} = require("../src/schema");

const ROOT = path.resolve(__dirname, "..", "..", "..");

function basePolicy() {
  return {
    schema: POLICY_SCHEMA,
    default: "deny",
    rules: [
      {
        id: "r1",
        match: { kind: "test" },
        effect: "allow",
        reason: "test rule",
      },
    ],
  };
}

test("example policy is valid", () => {
  const policy = JSON.parse(
    fs.readFileSync(path.join(ROOT, "examples", "policy.json"), "utf8")
  );
  validatePolicy(policy);
});

test("policy rejects unknown field", () => {
  const policy = basePolicy();
  policy.extra = 1;
  assert.throws(() => validatePolicy(policy), /unknown field/);
});

test("policy rejects duplicate rule id", () => {
  const policy = basePolicy();
  policy.rules.push({ ...policy.rules[0] });
  assert.throws(() => validatePolicy(policy), /duplicate rule id/);
});

test("policy rejects bad effect, float and unknown operator", () => {
  const badEffect = basePolicy();
  badEffect.rules[0].effect = "permit";
  assert.throws(() => validatePolicy(badEffect), ValidationError);

  const badFloat = basePolicy();
  badFloat.rules[0].match["attributes.x"] = 1.5;
  assert.throws(() => validatePolicy(badFloat), /floating-point/);

  const badOperator = basePolicy();
  badOperator.rules[0].match["attributes.x"] = { regex: ".*" };
  assert.throws(() => validatePolicy(badOperator), /unknown operator/);
});

test("action and request validation match v1 rules", () => {
  assert.throws(() => validateAction({ schema: ACTION_SCHEMA }), /missing required field 'kind'/);
  assert.throws(
    () => validateAction({ schema: ACTION_SCHEMA, kind: "x", os: "linux" }),
    /unknown field/
  );
  assert.throws(() => validateContext([]), ValidationError);
  validateRequest({
    schema: "pca.request.v1",
    action: { schema: ACTION_SCHEMA, kind: "test" },
  });
  assert.throws(
    () =>
      validateRequest({
        schema: "pca.request.v0",
        action: { schema: ACTION_SCHEMA, kind: "test" },
      }),
    ValidationError
  );
});
