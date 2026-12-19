"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { decide } = require("../src/engine");
const { LedgerError, appendReceipt, verifyLedger } = require("../src/ledger");

function tempLedger() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pca-ledger-"));
  return { dir, file: path.join(dir, "ledger.jsonl") };
}

function simpleDecision(kind = "x") {
  return decide(
    { schema: "pca.policy.v1", default: "allow", rules: [] },
    { schema: "pca.action.v1", kind }
  );
}

test("empty ledger is valid", () => {
  const { dir, file } = tempLedger();
  try {
    fs.writeFileSync(file, "", "utf8");
    const summary = verifyLedger(file);
    assert.equal(summary.valid, true);
    assert.equal(summary.count, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("append and verify chain", () => {
  const { dir, file } = tempLedger();
  try {
    const first = appendReceipt(file, simpleDecision("one"));
    const second = appendReceipt(file, simpleDecision("two"));
    assert.equal(first.seq, 1);
    assert.equal(second.seq, 2);
    assert.equal(second.prev, first.hash);
    const summary = verifyLedger(file);
    assert.equal(summary.count, 2);
    assert.equal(summary.head, second.hash);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("append repairs a missing trailing newline", () => {
  const { dir, file } = tempLedger();
  try {
    appendReceipt(file, simpleDecision("one"));
    const raw = fs.readFileSync(file, "utf8").replace(/\n$/, "");
    fs.writeFileSync(file, raw, "utf8");
    const second = appendReceipt(file, simpleDecision("two"));
    assert.equal(second.seq, 2);
    const summary = verifyLedger(file);
    assert.equal(summary.count, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("tampering decision is detected", () => {
  const { dir, file } = tempLedger();
  try {
    appendReceipt(file, simpleDecision("one"));
    const receipt = JSON.parse(fs.readFileSync(file, "utf8").trim());
    receipt.decision.effect = "deny";
    fs.writeFileSync(file, JSON.stringify(receipt) + "\n", "utf8");
    assert.throws(() => verifyLedger(file), /hash does not match/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("corrupt ledger is not extended", () => {
  const { dir, file } = tempLedger();
  try {
    appendReceipt(file, simpleDecision("one"));
    fs.appendFileSync(file, "not json\n", "utf8");
    assert.throws(() => appendReceipt(file, simpleDecision("two")), LedgerError);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("missing ledger fails verification", () => {
  const { dir, file } = tempLedger();
  try {
    assert.throws(() => verifyLedger(file), /not found/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
