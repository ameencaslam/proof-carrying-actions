"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const JS_DIR = path.resolve(__dirname, "..");
const ROOT = path.resolve(JS_DIR, "..", "..");
const EXAMPLES = path.join(ROOT, "examples");
const CLI = path.join(JS_DIR, "bin", "pca.js");

function runCli(args, input) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd: JS_DIR,
    input,
    encoding: "utf8",
  });
}

test("check allow, ask and deny", () => {
  const allow = runCli([
    "check",
    "--policy", path.join(EXAMPLES, "policy.json"),
    "--action", path.join(EXAMPLES, "action_allow.json"),
  ]);
  assert.equal(allow.status, 0, allow.stderr);
  assert.equal(JSON.parse(allow.stdout).effect, "allow");

  const ask = runCli([
    "check",
    "--policy", path.join(EXAMPLES, "policy.json"),
    "--action", path.join(EXAMPLES, "action_ask.json"),
    "--context", path.join(EXAMPLES, "context_dev.json"),
  ]);
  assert.equal(ask.status, 0, ask.stderr);
  assert.equal(JSON.parse(ask.stdout).effect, "ask");

  const deny = runCli([
    "check",
    "--policy", path.join(EXAMPLES, "policy.json"),
    "--action", path.join(EXAMPLES, "action_deny.json"),
    "--context", path.join(EXAMPLES, "context_dev.json"),
  ]);
  assert.equal(deny.status, 0, deny.stderr);
  assert.equal(JSON.parse(deny.stdout).effect, "deny");
});

test("validate, version and help", () => {
  const validate = runCli(["validate", "--policy", path.join(EXAMPLES, "policy.json")]);
  assert.equal(validate.status, 0, validate.stderr);
  assert.deepEqual(JSON.parse(validate.stdout), {
    schema: "pca.validation.v1",
    valid: true,
    rules: 8,
  });
  assert.equal(runCli(["version"]).stdout.trim(), "1.2.0");
  assert.equal(runCli(["--version"]).stdout.trim(), "1.2.0");
  assert.equal(runCli(["-V"]).stdout.trim(), "1.2.0");
  assert.match(runCli(["--help"]).stdout, /Usage: pca-js/);
});

test("serve and verify ledger", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pca-cli-"));
  try {
    const ledger = path.join(dir, "ledger.jsonl");
    const input = fs.readFileSync(path.join(EXAMPLES, "requests.jsonl"), "utf8");
    const result = runCli(
      ["serve", "--policy", path.join(EXAMPLES, "policy.json"), "--ledger", ledger],
      input
    );
    assert.equal(result.status, 0, result.stderr);
    const lines = result.stdout.trim().split(/\r?\n/).map((line) => JSON.parse(line));
    assert.deepEqual(lines.map((line) => line.effect), ["allow", "ask", "deny"]);
    const verify = runCli(["verify-ledger", "--ledger", ledger]);
    assert.equal(verify.status, 0, verify.stderr);
    const summary = JSON.parse(verify.stdout);
    assert.equal(summary.valid, true);
    assert.equal(summary.count, 3);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("serve reports an error and continues after a bad line", () => {
  const valid = JSON.stringify({
    schema: "pca.request.v1",
    action: { schema: "pca.action.v1", kind: "file.write", target: "/workspace/a" },
  });
  const result = runCli(
    ["serve", "--policy", path.join(EXAMPLES, "policy.json")],
    "not json\n\n" + valid + "\n"
  );
  assert.equal(result.status, 0, result.stderr);
  const lines = result.stdout.trim().split(/\r?\n/).map((line) => JSON.parse(line));
  assert.equal(lines.length, 2);
  assert.equal(lines[0].schema, "pca.error.v1");
  assert.equal(lines[1].effect, "allow");
});

test("signed commands match the Python CLI and verify records", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pca-cli-signed-"));
  try {
    const ledger = path.join(dir, "ledger.jsonl");
    const check = runCli([
      "check",
      "--policy", path.join(EXAMPLES, "policy.json"),
      "--action", path.join(EXAMPLES, "action_ask.json"),
      "--context", path.join(EXAMPLES, "context_dev.json"),
      "--ledger", ledger,
    ]);
    assert.equal(check.status, 0, check.stderr);
    const vectors = JSON.parse(
      fs.readFileSync(path.join(ROOT, "spec", "conformance", "signed-vectors.json"), "utf8")
    );
    const seedFile = path.join(dir, "seed.txt");
    fs.writeFileSync(seedFile, vectors.seed_hex + "\n", "utf8");
    const args = [
      "sign-checkpoint",
      "--ledger", ledger,
      "--ledger-id", "ledger-test",
      "--key-id", "key-a",
      "--seed-file", seedFile,
      "--issued-at", "2026-12-19T10:00:00Z",
    ];
    const signed = runCli(args);
    assert.equal(signed.status, 0, signed.stderr);
    const python = spawnSync("python3", ["-m", "pca", ...args], {
      cwd: ROOT,
      encoding: "utf8",
    });
    assert.equal(python.status, 0, python.stderr);
    assert.deepEqual(JSON.parse(signed.stdout), JSON.parse(python.stdout));

    const publicKey = runCli(["public-key", "--seed-file", seedFile]);
    assert.equal(publicKey.status, 0, publicKey.stderr);
    const keys = path.join(dir, "keys.json");
    fs.writeFileSync(
      keys,
      JSON.stringify({ "key-a": JSON.parse(publicKey.stdout).public_key }),
      "utf8"
    );
    const checkpoints = path.join(dir, "checkpoints.json");
    fs.writeFileSync(checkpoints, signed.stdout, "utf8");
    const checkpoint = runCli([
      "verify-checkpoints",
      "--ledger", ledger,
      "--ledger-id", "ledger-test",
      "--checkpoints", checkpoints,
      "--keys", keys,
    ]);
    assert.equal(checkpoint.status, 0, checkpoint.stderr);
    assert.equal(JSON.parse(checkpoint.stdout).valid, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("bad input exits with code 2 and an error object", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pca-cli-bad-"));
  try {
    const badAction = path.join(dir, "action.json");
    fs.writeFileSync(badAction, JSON.stringify({ schema: "pca.action.v1" }), "utf8");
    const result = runCli([
      "check",
      "--policy", path.join(EXAMPLES, "policy.json"),
      "--action", badAction,
    ]);
    assert.equal(result.status, 2);
    assert.equal(JSON.parse(result.stderr).schema, "pca.error.v1");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
