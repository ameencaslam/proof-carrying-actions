"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { canonicalString, digest } = require("../src/canonical");
const { decide } = require("../src/engine");
const { validatePolicy } = require("../src/schema");

const ROOT = path.resolve(__dirname, "..", "..", "..");
const VECTORS_PATH = path.join(ROOT, "spec", "conformance", "vectors.json");

function readJson(...parts) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, ...parts), "utf8"));
}

test("all conformance vectors match", () => {
  const data = readJson("spec", "conformance", "vectors.json");
  assert.ok(data.vectors.length > 20);
  for (const policy of Object.values(data.policies)) {
    validatePolicy(policy);
  }
  const decisions = new Map(
    readJson("spec", "conformance", "decisions.json").vectors.map((item) => [
      item.name,
      item.decision,
    ])
  );
  for (const vector of data.vectors) {
    const decision = decide(
      data.policies[vector.policy],
      vector.action,
      vector.context ?? {}
    );
    assert.deepEqual(decision, decisions.get(vector.name), vector.name);
    const expect = vector.expect;
    assert.equal(decision.effect, expect.effect, vector.name);
    assert.equal(decision.rule, expect.rule, vector.name);
    assert.deepEqual(decision.matched_rules, expect.matched_rules, vector.name);
    if (expect.effect === "ask") {
      assert.match(decision.approval_request, /^sha256:[0-9a-f]{64}$/, vector.name);
    } else {
      assert.equal(decision.approval_request, null, vector.name);
    }
  }
});

test("canonical JSON samples match the conformance file", () => {
  const data = readJson("spec", "conformance", "vectors.json");
  assert.ok(data.canonical_json_samples.length > 0);
  for (const sample of data.canonical_json_samples) {
    assert.equal(canonicalString(sample.value), sample.canonical, sample.name);
    assert.equal(digest(sample.value), sample.digest, sample.name);
  }
});

test("workspace write allows and destructive shell denies", () => {
  const policy = readJson("examples", "policy.json");
  const allow = readJson("examples", "action_allow.json");
  const ask = readJson("examples", "action_ask.json");
  const deny = readJson("examples", "action_deny.json");
  const context = readJson("examples", "context_dev.json");

  assert.equal(decide(policy, allow, {}).effect, "allow");
  assert.equal(decide(policy, ask, context).effect, "ask");
  const denied = decide(policy, deny, context);
  assert.equal(denied.effect, "deny");
  assert.equal(denied.rule, "deny-destructive-shell");
  assert.deepEqual(denied.matched_rules, ["ask-shell", "deny-destructive-shell"]);
});

test("decision is deterministic and rule order does not change semantics", () => {
  const policy = readJson("examples", "policy.json");
  const action = readJson("examples", "action_deny.json");
  const context = readJson("examples", "context_dev.json");
  const first = decide(policy, action, context);
  const second = decide(JSON.parse(JSON.stringify(policy)), JSON.parse(JSON.stringify(action)), context);
  assert.deepEqual(first, second);

  const reversed = JSON.parse(JSON.stringify(policy));
  reversed.rules.reverse();
  const reordered = decide(reversed, action, context);
  for (const key of ["effect", "reason", "rule", "matched_rules", "action", "context"]) {
    assert.deepEqual(first[key], reordered[key]);
  }
});
