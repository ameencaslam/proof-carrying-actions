"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const {
  CanonicalError,
  canonicalBytes,
  canonicalString,
  digest,
} = require("../src/canonical");

test("canonical JSON sorts keys and ignores insertion order", () => {
  const left = { b: 1, a: [true, null, "x"] };
  const right = { a: [true, null, "x"], b: 1 };
  assert.equal(canonicalString(left), '{"a":[true,null,"x"],"b":1}');
  assert.equal(canonicalString(right), canonicalString(left));
  assert.equal(digest(right), digest(left));
});

test("canonical JSON keeps utf-8 characters unescaped", () => {
  assert.deepEqual(canonicalBytes({ x: "café" }), Buffer.from('{"x":"café"}', "utf8"));
});

test("digest matches sha256 of canonical bytes", () => {
  const value = { schema: "x", n: 7 };
  const expected =
    "sha256:" + crypto.createHash("sha256").update('{"n":7,"schema":"x"}').digest("hex");
  assert.equal(digest(value), expected);
});

test("canonical JSON rejects floats and unsafe integers", () => {
  assert.throws(() => canonicalString({ x: 1.5 }), CanonicalError);
  assert.throws(() => canonicalString([0.5]), CanonicalError);
  assert.throws(() => canonicalString(Number.MAX_SAFE_INTEGER + 1), CanonicalError);
});

test("boolean and integer are distinct JSON types", () => {
  assert.notEqual(canonicalString(true), canonicalString(1));
});

test("unsupported values are rejected", () => {
  assert.throws(() => canonicalString({ x: undefined }), CanonicalError);
  assert.throws(() => canonicalString({ x: BigInt(1) }), CanonicalError);
  assert.throws(() => canonicalString(new Date(0)), CanonicalError);
});
