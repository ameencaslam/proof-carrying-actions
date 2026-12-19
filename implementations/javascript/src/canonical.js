"use strict";

const crypto = require("node:crypto");

const GENESIS_HASH = "sha256:" + "0".repeat(64);

class CanonicalError extends Error {
  constructor(message) {
    super(message);
    this.name = "CanonicalError";
  }
}

function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function checkJsonValue(value, path = "$") {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isInteger(value)) {
      throw new CanonicalError(
        `${path}: floating-point numbers are not supported in v1`
      );
    }
    if (!Number.isSafeInteger(value)) {
      throw new CanonicalError(
        `${path}: integer is outside the safe range supported by this implementation`
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => checkJsonValue(item, `${path}[${index}]`));
    return;
  }
  if (isPlainObject(value)) {
    for (const [key, item] of Object.entries(value)) {
      checkJsonValue(item, `${path}.${key}`);
    }
    return;
  }
  throw new CanonicalError(`${path}: unsupported value type ${typeof value}`);
}

function compareCodePoints(left, right) {
  const a = Array.from(left);
  const b = Array.from(right);
  const shared = Math.min(a.length, b.length);
  for (let index = 0; index < shared; index += 1) {
    const difference = a[index].codePointAt(0) - b[index].codePointAt(0);
    if (difference !== 0) {
      return difference;
    }
  }
  return a.length - b.length;
}

function serialize(value) {
  if (value === null) {
    return "null";
  }
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(serialize).join(",") + "]";
  }
  const keys = Object.keys(value).sort(compareCodePoints);
  return (
    "{" +
    keys.map((key) => JSON.stringify(key) + ":" + serialize(value[key])).join(",") +
    "}"
  );
}

function canonicalString(value) {
  checkJsonValue(value);
  return serialize(value);
}

function canonicalBytes(value) {
  return Buffer.from(canonicalString(value), "utf8");
}

function digest(value) {
  return "sha256:" + crypto.createHash("sha256").update(canonicalBytes(value)).digest("hex");
}

module.exports = {
  GENESIS_HASH,
  CanonicalError,
  canonicalBytes,
  canonicalString,
  checkJsonValue,
  compareCodePoints,
  digest,
  isPlainObject,
};
