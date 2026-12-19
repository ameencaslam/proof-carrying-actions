"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { decide } = require("../src/engine");
const { appendReceipt } = require("../src/ledger");
const {
  buildApprovalBody,
  buildCheckpointBody,
  decodeBase64url,
  encodePublicKey,
  publicKeyFromSeed,
  signApproval,
  signBytes,
  signCheckpoint,
  verifyApprovalForDecision,
  verifyBytes,
  verifyCheckpoints,
  verifySignedApproval,
} = require("../src/signed");

const JS_DIR = path.resolve(__dirname, "..");
const ROOT = path.resolve(JS_DIR, "..", "..");
const EXAMPLES = path.join(ROOT, "examples");
const VECTORS = path.join(ROOT, "spec", "conformance", "signed-vectors.json");

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "pca-signed-"));
}

function exampleDecision() {
  const policy = JSON.parse(fs.readFileSync(path.join(EXAMPLES, "policy.json"), "utf8"));
  const action = JSON.parse(fs.readFileSync(path.join(EXAMPLES, "action_ask.json"), "utf8"));
  const context = JSON.parse(fs.readFileSync(path.join(EXAMPLES, "context_dev.json"), "utf8"));
  return decide(policy, action, context);
}

test("signed records match the cross-language conformance vectors", () => {
  const vectors = JSON.parse(fs.readFileSync(VECTORS, "utf8"));
  const seed = Buffer.from(vectors.seed_hex, "hex");
  const publicKey = publicKeyFromSeed(seed);
  assert.equal(encodePublicKey(publicKey), vectors.public_key);

  for (const name of ["checkpoint", "approval"]) {
    const vector = vectors[name];
    const envelope = vector.envelope;
    const input = Buffer.from(vector.canonical_signature_input, "utf8");
    assert.deepEqual(signBytes(seed, input), decodeBase64url(envelope.sig));
    assert.equal(verifyBytes(publicKey, input, decodeBase64url(envelope.sig)), true);
    assert.equal(
      verifyBytes(Buffer.alloc(32), input, decodeBase64url(envelope.sig)),
      false
    );
  }
  const keys = {
    "ledger-key-2026-01": vectors.public_key,
    "approver-key-ops-1": vectors.public_key,
  };
  const approval = verifySignedApproval(vectors.approval.envelope, keys, {
    now: "2026-12-19T09:10:00Z",
  });
  assert.equal(approval.approval_id, "apr-0001");
});

test("checkpoint chain catches truncation and conflicting heads", () => {
  const dir = tempDir();
  try {
    const ledger = path.join(dir, "ledger.jsonl");
    const decision = exampleDecision();
    appendReceipt(ledger, decision);
    appendReceipt(ledger, decision);
    const seed = Buffer.alloc(32, 7);
    const first = signCheckpoint(
      buildCheckpointBody({
        ledger: "ledger-test",
        seq: 1,
        head: JSON.parse(fs.readFileSync(ledger, "utf8").split("\n")[0]).hash,
        issuedAt: "2026-12-19T10:00:00Z",
      }),
      "key-a",
      seed
    );
    const second = signCheckpoint(
      buildCheckpointBody({
        ledger: "ledger-test",
        seq: 2,
        head: JSON.parse(fs.readFileSync(ledger, "utf8").split("\n")[1]).hash,
        issuedAt: "2026-12-19T10:01:00Z",
      }),
      "key-a",
      seed
    );
    const keys = { "key-a": encodePublicKey(publicKeyFromSeed(seed)) };
    const checked = verifyCheckpoints(ledger, [first, second], keys, {
      ledgerId: "ledger-test",
    });
    assert.equal(checked.latest.seq, 2);

    const conflicting = signCheckpoint(
      {
        ...second.body,
        head: "sha256:" + "0".repeat(64),
      },
      "key-a",
      seed
    );
    assert.throws(
      () => verifyCheckpoints(ledger, [first, conflicting], keys, { ledgerId: "ledger-test" }),
      /does not match ledger/
    );

    const onlyFirst = fs.readFileSync(ledger, "utf8").split("\n")[0] + "\n";
    fs.writeFileSync(ledger, onlyFirst, "utf8");
    assert.throws(
      () => verifyCheckpoints(ledger, [first, second], keys, { ledgerId: "ledger-test" }),
      /beyond the ledger/
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("signed approval rejects invalid allowed skew", () => {
  const decision = exampleDecision();
  const seed = Buffer.alloc(32, 9);
  const body = buildApprovalBody({
    request: decision.approval_request,
    approvalId: "apr-0001",
    approverKeyId: "approver-key",
    grantedAt: "2026-12-19T09:55:00Z",
    expiresAt: "2026-12-19T10:15:00Z",
  });
  const envelope = signApproval(body, "approver-key", seed);
  const keys = { "approver-key": encodePublicKey(publicKeyFromSeed(seed)) };
  for (const skew of [NaN, Infinity, -1, 86401]) {
    assert.throws(
      () =>
        verifySignedApproval(envelope, keys, {
          now: "2026-12-19T10:00:00Z",
          allowedSkewSeconds: skew,
        }),
      /allowed_skew_seconds/
    );
  }
});

test("approval binds the request, freshness and single use", () => {
  const decision = exampleDecision();
  assert.equal(decision.effect, "ask");
  const seed = Buffer.alloc(32, 9);
  const body = buildApprovalBody({
    request: decision.approval_request,
    approvalId: "apr-0001",
    approverKeyId: "approver-key",
    grantedAt: "2026-12-19T09:55:00Z",
    expiresAt: "2026-12-19T10:15:00Z",
  });
  const envelope = signApproval(body, "approver-key", seed);
  const policy = JSON.parse(fs.readFileSync(path.join(EXAMPLES, "policy.json"), "utf8"));
  const action = JSON.parse(fs.readFileSync(path.join(EXAMPLES, "action_ask.json"), "utf8"));
  const context = JSON.parse(fs.readFileSync(path.join(EXAMPLES, "context_dev.json"), "utf8"));
  const keys = { "approver-key": encodePublicKey(publicKeyFromSeed(seed)) };
  const checked = verifyApprovalForDecision(envelope, {
    policy,
    action,
    context,
    trustedKeys: keys,
    now: "2026-12-19T10:00:00Z",
  });
  assert.equal(checked.approval_id, "apr-0001");

  assert.throws(
    () =>
      verifyApprovalForDecision(envelope, {
        policy,
        action,
        context,
        trustedKeys: keys,
        now: "2026-12-19T10:00:00Z",
        consumed: new Set(["apr-0001"]),
      }),
    /already consumed/
  );
  assert.throws(
    () =>
      verifyApprovalForDecision(envelope, {
        policy,
        action,
        context,
        trustedKeys: keys,
        now: "2026-12-19T10:15:00Z",
      }),
    /expired/
  );
});
