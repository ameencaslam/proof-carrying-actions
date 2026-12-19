"use strict";

const fs = require("node:fs");
const {
  GENESIS_HASH,
  CanonicalError,
  canonicalString,
  digest,
  isPlainObject,
} = require("./canonical");

const RECEIPT_SCHEMA = "pca.receipt.v1";

class LedgerError extends Error {
  constructor(message) {
    super(message);
    this.name = "LedgerError";
  }
}

function readReceipts(path) {
  const text = fs.readFileSync(path, "utf8");
  const receipts = [];
  const lines = text.split(/\r?\n/);
  lines.forEach((raw, index) => {
    if (raw.trim() === "") {
      return;
    }
    try {
      receipts.push(JSON.parse(raw));
    } catch (error) {
      throw new LedgerError(`line ${index + 1}: invalid JSON: ${error.message}`);
    }
  });
  return receipts;
}

function receiptBody(receipt) {
  return {
    schema: receipt.schema,
    seq: receipt.seq,
    prev: receipt.prev,
    decision: receipt.decision,
  };
}

function appendReceipt(path, decision) {
  if (!isPlainObject(decision)) {
    throw new LedgerError("decision must be an object");
  }
  let prev = GENESIS_HASH;
  let seq = 1;
  if (fs.existsSync(path) && fs.statSync(path).size > 0) {
    const summary = verifyLedger(path);
    prev = summary.head;
    seq = summary.count + 1;
  }

  const receipt = {
    schema: RECEIPT_SCHEMA,
    seq,
    prev,
    decision,
  };
  try {
    receipt.hash = digest(receipt);
  } catch (error) {
    if (error instanceof CanonicalError) {
      throw new LedgerError(`cannot encode receipt: ${error.message}`);
    }
    throw error;
  }

  let line;
  try {
    line = canonicalString(receipt) + "\n";
  } catch (error) {
    if (error instanceof CanonicalError) {
      throw new LedgerError(`cannot encode receipt: ${error.message}`);
    }
    throw error;
  }
  const needsNewline =
    fs.existsSync(path) &&
    fs.statSync(path).size > 0 &&
    fs.readFileSync(path)[fs.statSync(path).size - 1] !== 0x0a;
  fs.appendFileSync(path, (needsNewline ? "\n" : "") + line, "utf8");
  return receipt;
}

function verifyLedgerHashes(path) {
  if (!fs.existsSync(path)) {
    throw new LedgerError("ledger file not found");
  }
  const receipts = readReceipts(path);
  let prev = GENESIS_HASH;
  const hashes = [GENESIS_HASH];
  receipts.forEach((receipt, index) => {
    const line = index + 1;
    if (!isPlainObject(receipt)) {
      throw new LedgerError(`line ${line}: receipt must be an object`);
    }
    if (receipt.schema !== RECEIPT_SCHEMA) {
      throw new LedgerError(`line ${line}: schema must be '${RECEIPT_SCHEMA}'`);
    }
    if (typeof receipt.seq !== "number" || !Number.isInteger(receipt.seq) || receipt.seq !== line) {
      throw new LedgerError(`line ${line}: seq must equal ${line}`);
    }
    if (receipt.prev !== prev) {
      throw new LedgerError(`line ${line}: prev hash does not match chain`);
    }
    if (!isPlainObject(receipt.decision)) {
      throw new LedgerError(`line ${line}: decision must be an object`);
    }
    let expectedHash;
    try {
      expectedHash = digest(receiptBody(receipt));
    } catch (error) {
      if (error instanceof CanonicalError) {
        throw new LedgerError(`line ${line}: cannot encode receipt: ${error.message}`);
      }
      throw error;
    }
    if (receipt.hash !== expectedHash) {
      throw new LedgerError(`line ${line}: hash does not match receipt`);
    }
    prev = expectedHash;
    hashes.push(expectedHash);
  });
  const summary = { schema: "pca.ledger.v1", valid: true, count: receipts.length, head: prev };
  return { summary, hashes };
}

function verifyLedger(path) {
  return verifyLedgerHashes(path).summary;
}

module.exports = {
  RECEIPT_SCHEMA,
  LedgerError,
  appendReceipt,
  verifyLedger,
  verifyLedgerHashes,
};
