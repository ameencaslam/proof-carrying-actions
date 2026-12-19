"use strict";

const fs = require("node:fs");
const readline = require("node:readline");
const { canonicalString, isPlainObject } = require("./canonical");
const { decide } = require("./engine");
const { LedgerError, appendReceipt, verifyLedger, verifyLedgerHashes } = require("./ledger");
const {
  SignedRecordError,
  buildApprovalBody,
  buildCheckpointBody,
  decodeBase64url,
  encodePublicKey,
  publicKeyFromSeed,
  signApproval,
  signCheckpoint,
  verifyApprovalForDecision,
  verifyCheckpoints,
} = require("./signed");
const {
  ERROR_SCHEMA,
  ValidationError,
  validatePolicy,
  validateRequest,
} = require("./schema");
const { version: VERSION } = require("../package.json");

const EXIT_OK = 0;
const EXIT_ERROR = 2;

class CliError extends Error {}

function emitError(message, stream = process.stderr) {
  stream.write(
    canonicalString({ schema: ERROR_SCHEMA, error: String(message) }) + "\n"
  );
}

function prettyJson(value) {
  return JSON.stringify(JSON.parse(canonicalString(value)), null, 2);
}

function readJsonFile(path) {
  return JSON.parse(fs.readFileSync(path, "utf8"));
}

function parseOptions(args, allowed, flags = []) {
  const options = {};
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (!arg.startsWith("--")) {
      throw new CliError(`unexpected argument '${arg}'`);
    }
    const key = arg.slice(2);
    if (flags.includes(key)) {
      options[key] = true;
      continue;
    }
    if (!allowed.includes(key)) {
      throw new CliError(`unknown option '--${key}'`);
    }
    if (index + 1 >= args.length) {
      throw new CliError(`option '--${key}' needs a value`);
    }
    options[key] = args[index + 1];
    index += 1;
  }
  return options;
}

function nowUtc() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function readSeed(path) {
  let text = fs.readFileSync(path, "utf8").trim();
  let seed;
  if (text.startsWith("base64url:")) {
    seed = decodeBase64url(text, "seed");
  } else {
    text = text.startsWith("0x") ? text.slice(2) : text;
    if (!/^[0-9a-fA-F]+$/.test(text) || text.length % 2 !== 0) {
      throw new SignedRecordError("seed must be hex or base64url");
    }
    seed = Buffer.from(text, "hex");
  }
  if (seed.length !== 32) {
    throw new SignedRecordError("seed must be 32 bytes");
  }
  return seed;
}

function readEnvelopes(path) {
  const text = fs.readFileSync(path, "utf8").trim();
  if (text === "") return [];
  try {
    const value = JSON.parse(text);
    return Array.isArray(value) ? value : [value];
  } catch (error) {
    return text.split(/\r?\n/).filter((line) => line.trim() !== "").map((line, index) => {
      try {
        return JSON.parse(line);
      } catch (lineError) {
        throw new SignedRecordError(`line ${index + 1}: invalid JSON: ${lineError.message}`);
      }
    });
  }
}

function readPolicyActionContext(options) {
  const policy = readJsonFile(options.policy);
  const action = readJsonFile(options.action);
  const context = options.context ? readJsonFile(options.context) : {};
  return { policy, action, context };
}

function runCheck(args) {
  let options;
  try {
    options = parseOptions(args, ["policy", "action", "context", "ledger"]);
    if (!options.policy || !options.action) {
      throw new CliError("check requires --policy and --action");
    }
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }
  try {
    const policy = readJsonFile(options.policy);
    const action = readJsonFile(options.action);
    const context = options.context ? readJsonFile(options.context) : {};
    if (!isPlainObject(context)) {
      throw new ValidationError("$context: must be an object");
    }
    const decision = decide(policy, action, context);
    if (options.ledger) {
      appendReceipt(options.ledger, decision);
    }
    process.stdout.write(prettyJson(decision) + "\n");
  } catch (error) {
    if (
      error instanceof ValidationError ||
      error instanceof LedgerError ||
      error instanceof SyntaxError ||
      error.code === "ENOENT"
    ) {
      emitError(error.message);
      return EXIT_ERROR;
    }
    throw error;
  }
  return EXIT_OK;
}

function runValidate(args) {
  let options;
  try {
    options = parseOptions(args, ["policy"]);
    if (!options.policy) {
      throw new CliError("validate requires --policy");
    }
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }
  try {
    const policy = readJsonFile(options.policy);
    validatePolicy(policy);
    process.stdout.write(
      prettyJson({ schema: "pca.validation.v1", valid: true, rules: policy.rules.length }) + "\n"
    );
  } catch (error) {
    if (error instanceof ValidationError || error instanceof SyntaxError || error.code === "ENOENT") {
      emitError(error.message);
      return EXIT_ERROR;
    }
    throw error;
  }
  return EXIT_OK;
}

async function runServe(args) {
  let options;
  try {
    options = parseOptions(args, ["policy", "ledger"]);
    if (!options.policy) {
      throw new CliError("serve requires --policy");
    }
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }

  let policy;
  try {
    policy = readJsonFile(options.policy);
    validatePolicy(policy);
  } catch (error) {
    if (error instanceof ValidationError || error instanceof SyntaxError || error.code === "ENOENT") {
      emitError(error.message);
      return EXIT_ERROR;
    }
    throw error;
  }

  const lines = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const raw of lines) {
    if (raw.trim() === "") {
      continue;
    }
    try {
      const request = JSON.parse(raw);
      validateRequest(request);
      const context = request.context === undefined ? {} : request.context;
      const decision = decide(policy, request.action, context);
      if (options.ledger) {
        appendReceipt(options.ledger, decision);
      }
      process.stdout.write(canonicalString(decision) + "\n");
    } catch (error) {
      if (error instanceof ValidationError || error instanceof LedgerError || error instanceof SyntaxError) {
        emitError(error.message, process.stdout);
      } else {
        throw error;
      }
    }
  }
  return EXIT_OK;
}

function runPublicKey(args) {
  let options;
  try {
    options = parseOptions(args, ["seed-file"]);
    if (!options["seed-file"]) throw new CliError("public-key requires --seed-file");
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }
  try {
    const seed = readSeed(options["seed-file"]);
    process.stdout.write(
      prettyJson({
        schema: "pca.public_key.v1",
        public_key: encodePublicKey(publicKeyFromSeed(seed)),
      }) + "\n"
    );
  } catch (error) {
    if (error instanceof SignedRecordError || error.code === "ENOENT") {
      emitError(error.message);
      return EXIT_ERROR;
    }
    throw error;
  }
  return EXIT_OK;
}

function runSignCheckpoint(args) {
  let options;
  try {
    options = parseOptions(args, ["ledger", "ledger-id", "key-id", "seed-file", "issued-at", "seq"]);
    if (!options.ledger || !options["ledger-id"] || !options["key-id"] || !options["seed-file"]) {
      throw new CliError("sign-checkpoint requires --ledger, --ledger-id, --key-id and --seed-file");
    }
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }
  try {
    const { summary, hashes } = verifyLedgerHashes(options.ledger);
    let seq = summary.count;
    if (options.seq !== undefined) {
      if (!/^\d+$/.test(options.seq)) throw new SignedRecordError("seq must be a non-negative integer");
      seq = Number(options.seq);
    }
    if (seq > summary.count) throw new SignedRecordError("seq is outside the ledger");
    const body = buildCheckpointBody({
      ledger: options["ledger-id"],
      seq,
      head: hashes[seq],
      issuedAt: options["issued-at"] || nowUtc(),
    });
    const envelope = signCheckpoint(body, options["key-id"], readSeed(options["seed-file"]));
    process.stdout.write(prettyJson(envelope) + "\n");
  } catch (error) {
    if (
      error instanceof SignedRecordError ||
      error instanceof LedgerError ||
      error.code === "ENOENT"
    ) {
      emitError(error.message);
      return EXIT_ERROR;
    }
    throw error;
  }
  return EXIT_OK;
}

function runVerifyCheckpoints(args) {
  let options;
  try {
    options = parseOptions(args, ["ledger", "ledger-id", "checkpoints", "keys", "previous"]);
    if (!options.ledger || !options["ledger-id"] || !options.checkpoints || !options.keys) {
      throw new CliError(
        "verify-checkpoints requires --ledger, --ledger-id, --checkpoints and --keys"
      );
    }
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }
  try {
    const keys = readJsonFile(options.keys);
    const checkpoints = readEnvelopes(options.checkpoints);
    const previous = options.previous ? readJsonFile(options.previous) : null;
    const checked = verifyCheckpoints(options.ledger, checkpoints, keys, {
      ledgerId: options["ledger-id"],
      previous,
    });
    process.stdout.write(
      prettyJson({
        schema: "pca.checkpoint_check.v1",
        valid: true,
        ledger: options["ledger-id"],
        ledger_count: checked.summary.count,
        ledger_head: checked.summary.head,
        checkpoint: checked.latest,
      }) + "\n"
    );
  } catch (error) {
    if (
      error instanceof SignedRecordError ||
      error instanceof LedgerError ||
      error instanceof SyntaxError ||
      error.code === "ENOENT"
    ) {
      emitError(error.message);
      return EXIT_ERROR;
    }
    throw error;
  }
  return EXIT_OK;
}

function runSignApproval(args) {
  let options;
  try {
    options = parseOptions(
      args,
      ["policy", "action", "context", "approval-id", "approver-key-id", "seed-file", "granted-at", "expires-at"],
      ["reusable"]
    );
    if (
      !options.policy ||
      !options.action ||
      !options["approval-id"] ||
      !options["approver-key-id"] ||
      !options["seed-file"] ||
      !options["expires-at"]
    ) {
      throw new CliError("sign-approval is missing a required option");
    }
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }
  try {
    const { policy, action, context } = readPolicyActionContext(options);
    const decision = decide(policy, action, context);
    if (decision.effect !== "ask" || !decision.approval_request) {
      throw new SignedRecordError("decision effect is not ask");
    }
    const body = buildApprovalBody({
      request: decision.approval_request,
      approvalId: options["approval-id"],
      approverKeyId: options["approver-key-id"],
      grantedAt: options["granted-at"] || nowUtc(),
      expiresAt: options["expires-at"],
      singleUse: !options.reusable,
    });
    const envelope = signApproval(body, options["approver-key-id"], readSeed(options["seed-file"]));
    process.stdout.write(prettyJson(envelope) + "\n");
  } catch (error) {
    if (
      error instanceof SignedRecordError ||
      error instanceof SyntaxError ||
      error.code === "ENOENT"
    ) {
      emitError(error.message);
      return EXIT_ERROR;
    }
    throw error;
  }
  return EXIT_OK;
}

function runVerifyApproval(args) {
  let options;
  try {
    options = parseOptions(args, ["policy", "action", "context", "envelope", "keys", "now", "skew", "consumed"]);
    if (!options.policy || !options.action || !options.envelope || !options.keys) {
      throw new CliError("verify-approval requires --policy, --action, --envelope and --keys");
    }
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }
  try {
    const { policy, action, context } = readPolicyActionContext(options);
    const keys = readJsonFile(options.keys);
    const envelope = readJsonFile(options.envelope);
    let consumed = null;
    if (options.consumed) {
      const values = readJsonFile(options.consumed);
      if (!Array.isArray(values) || values.some((value) => typeof value !== "string")) {
        throw new SignedRecordError("consumed file must be a JSON list of strings");
      }
      consumed = new Set(values);
    }
    let skew = 0;
    if (options.skew !== undefined) {
      skew = Number(options.skew);
      if (!Number.isFinite(skew) || skew < 0) {
        throw new SignedRecordError("skew must be a non-negative number");
      }
    }
    const body = verifyApprovalForDecision(envelope, {
      policy,
      action,
      context,
      trustedKeys: keys,
      now: options.now || nowUtc(),
      allowedSkewSeconds: skew,
      consumed,
    });
    process.stdout.write(
      prettyJson({
        schema: "pca.approval_check.v1",
        valid: true,
        approval_id: body.approval_id,
        request: body.request,
        single_use: body.single_use,
      }) + "\n"
    );
  } catch (error) {
    if (
      error instanceof SignedRecordError ||
      error instanceof ValidationError ||
      error instanceof SyntaxError ||
      error.code === "ENOENT"
    ) {
      emitError(error.message);
      return EXIT_ERROR;
    }
    throw error;
  }
  return EXIT_OK;
}

function runVerifyLedger(args) {
  let options;
  try {
    options = parseOptions(args, ["ledger"]);
    if (!options.ledger) {
      throw new CliError("verify-ledger requires --ledger");
    }
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }
  try {
    const summary = verifyLedger(options.ledger);
    process.stdout.write(prettyJson(summary) + "\n");
  } catch (error) {
    if (error instanceof LedgerError || (error instanceof Error && error.code === "ENOENT")) {
      emitError(error.message);
      return EXIT_ERROR;
    }
    throw error;
  }
  return EXIT_OK;
}

const USAGE = `Usage: pca-js <command> [options]

Commands:
  version
  check --policy FILE --action FILE [--context FILE] [--ledger FILE]
  validate --policy FILE
  serve --policy FILE [--ledger FILE]
  verify-ledger --ledger FILE
  public-key --seed-file FILE
  sign-checkpoint --ledger FILE --ledger-id ID --key-id ID --seed-file FILE [--issued-at TIME] [--seq N]
  verify-checkpoints --ledger FILE --ledger-id ID --checkpoints FILE --keys FILE [--previous FILE]
  sign-approval --policy FILE --action FILE [--context FILE] --approval-id ID --approver-key-id ID --seed-file FILE --expires-at TIME [--granted-at TIME] [--reusable]
  verify-approval --policy FILE --action FILE [--context FILE] --envelope FILE --keys FILE [--now TIME] [--skew SECONDS] [--consumed FILE]
`;

async function main(argv = process.argv.slice(2)) {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    process.stdout.write(USAGE);
    return EXIT_OK;
  }
  if (argv[0] === "--version" || argv[0] === "-V") {
    process.stdout.write(VERSION + "\n");
    return EXIT_OK;
  }
  const [command, ...rest] = argv;
  try {
    if (command === "version") {
      process.stdout.write(VERSION + "\n");
      return EXIT_OK;
    }
    if (command === "check") return runCheck(rest);
    if (command === "validate") return runValidate(rest);
    if (command === "serve") return await runServe(rest);
    if (command === "verify-ledger") return runVerifyLedger(rest);
    if (command === "public-key") return runPublicKey(rest);
    if (command === "sign-checkpoint") return runSignCheckpoint(rest);
    if (command === "verify-checkpoints") return runVerifyCheckpoints(rest);
    if (command === "sign-approval") return runSignApproval(rest);
    if (command === "verify-approval") return runVerifyApproval(rest);
    throw new CliError(`unknown command '${command}'`);
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }
}

module.exports = { main };
