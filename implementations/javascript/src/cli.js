"use strict";

const fs = require("node:fs");
const readline = require("node:readline");
const { canonicalString, isPlainObject } = require("./canonical");
const { decide } = require("./engine");
const { LedgerError, appendReceipt, verifyLedger } = require("./ledger");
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

function parseOptions(args, allowed) {
  const options = {};
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (!arg.startsWith("--")) {
      throw new CliError(`unexpected argument '${arg}'`);
    }
    const key = arg.slice(2);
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
`;

async function main(argv = process.argv.slice(2)) {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    process.stdout.write(USAGE);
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
    throw new CliError(`unknown command '${command}'`);
  } catch (error) {
    emitError(error.message);
    return EXIT_ERROR;
  }
}

module.exports = { main };
