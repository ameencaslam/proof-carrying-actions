"use strict";

const crypto = require("node:crypto");
const { canonicalBytes, isPlainObject } = require("./canonical");
const { decide } = require("./engine");
const { LedgerError, verifyLedgerHashes } = require("./ledger");

const CHECKPOINT_SCHEMA = "pca.checkpoint.v1";
const SIGNED_CHECKPOINT_SCHEMA = "pca.signed_checkpoint.v1";
const APPROVAL_RECORD_SCHEMA = "pca.approval_record.v1";
const SIGNED_APPROVAL_SCHEMA = "pca.signed_approval.v1";
const ALGORITHM = "ed25519";
const SIGNATURE_PREFIX = "base64url:";
const CHECKPOINT_DOMAIN = Buffer.from("pca.signed_checkpoint.v1\n", "utf8");
const APPROVAL_DOMAIN = Buffer.from("pca.signed_approval.v1\n", "utf8");
const DIGEST_PATTERN = /^sha256:[0-9a-f]{64}$/;
const TIME_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

class SignedRecordError extends Error {
  constructor(message) {
    super(message);
    this.name = "SignedRecordError";
  }
}

function requireString(value, name) {
  if (typeof value !== "string" || value.length === 0) {
    throw new SignedRecordError(`${name} must be a non-empty string`);
  }
  return value;
}

function requireInt(value, name) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new SignedRecordError(`${name} must be a non-negative integer`);
  }
  return value;
}

function requireDigest(value, name) {
  if (typeof value !== "string" || !DIGEST_PATTERN.test(value)) {
    throw new SignedRecordError(`${name} must be a sha256 digest`);
  }
  return value;
}

function parseTime(value, name) {
  if (typeof value !== "string" || !TIME_PATTERN.test(value)) {
    throw new SignedRecordError(`${name} must be an RFC 3339 timestamp`);
  }
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) {
    throw new SignedRecordError(`${name} must be an RFC 3339 timestamp`);
  }
  return parsed;
}

function encodeBase64url(data) {
  return SIGNATURE_PREFIX + Buffer.from(data).toString("base64url");
}

function decodeBase64url(text, name = "value") {
  if (typeof text !== "string" || !text.startsWith(SIGNATURE_PREFIX)) {
    throw new SignedRecordError(`${name} must start with ${SIGNATURE_PREFIX}`);
  }
  const payload = text.slice(SIGNATURE_PREFIX.length);
  if (!/^[A-Za-z0-9_-]+$/.test(payload)) {
    throw new SignedRecordError(`${name} must be unpadded base64url`);
  }
  const decoded = Buffer.from(payload, "base64url");
  if (decoded.toString("base64url") !== payload) {
    throw new SignedRecordError(`${name} is not canonical base64url`);
  }
  return decoded;
}

function seedBytes(seed) {
  if (!Buffer.isBuffer(seed) && !(seed instanceof Uint8Array)) {
    throw new SignedRecordError("Ed25519 seed must be 32 bytes");
  }
  const bytes = Buffer.from(seed);
  if (bytes.length !== 32) {
    throw new SignedRecordError("Ed25519 seed must be 32 bytes");
  }
  return bytes;
}

function privateKeyFromSeed(seed) {
  const bytes = seedBytes(seed);
  return crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_PREFIX, bytes]),
    format: "der",
    type: "pkcs8",
  });
}

function publicKeyFromSeed(seed) {
  const key = privateKeyFromSeed(seed);
  const der = crypto.createPublicKey(key).export({ format: "der", type: "spki" });
  return der.subarray(der.length - 32);
}

function signBytes(seed, message) {
  return crypto.sign(null, Buffer.from(message), privateKeyFromSeed(seed));
}

function verifyBytes(publicKey, message, signature) {
  const keyBytes = Buffer.from(publicKey);
  if (keyBytes.length !== 32) {
    return false;
  }
  const signatureBytes = Buffer.from(signature);
  if (signatureBytes.length !== 64) {
    return false;
  }
  try {
    const key = crypto.createPublicKey({
      key: Buffer.concat([SPKI_PREFIX, keyBytes]),
      format: "der",
      type: "spki",
    });
    return crypto.verify(null, Buffer.from(message), key, signatureBytes);
  } catch (error) {
    return false;
  }
}

function encodePublicKey(publicKey) {
  const key = Buffer.from(publicKey);
  if (key.length !== 32) {
    throw new SignedRecordError("Ed25519 public key must be 32 bytes");
  }
  return encodeBase64url(key);
}

function trustedKey(value, keyId) {
  let key;
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    key = Buffer.from(value);
  } else if (isPlainObject(value)) {
    key = decodeBase64url(value.public_key, `trusted key ${keyId}`);
  } else {
    key = decodeBase64url(value, `trusted key ${keyId}`);
  }
  if (key.length !== 32) {
    throw new SignedRecordError(`trusted key ${keyId} must be 32 bytes`);
  }
  return key;
}

function keyFromMap(trustedKeys, keyId) {
  requireString(keyId, "key_id");
  if (!isPlainObject(trustedKeys) || !Object.prototype.hasOwnProperty.call(trustedKeys, keyId)) {
    throw new SignedRecordError(`unknown key_id '${keyId}'`);
  }
  return trustedKey(trustedKeys[keyId], keyId);
}

function exactKeys(object, expected, label) {
  if (!isPlainObject(object)) {
    throw new SignedRecordError(`${label} must be an object`);
  }
  const keys = Object.keys(object).sort();
  const wanted = [...expected].sort();
  if (keys.length !== wanted.length || keys.some((key, index) => key !== wanted[index])) {
    throw new SignedRecordError(`${label} has unexpected or missing fields`);
  }
}

function validateCheckpointBody(body) {
  exactKeys(body, ["schema", "ledger", "seq", "count", "head", "issued_at"], "checkpoint body");
  if (body.schema !== CHECKPOINT_SCHEMA) {
    throw new SignedRecordError(`checkpoint schema must be '${CHECKPOINT_SCHEMA}'`);
  }
  requireString(body.ledger, "ledger");
  const seq = requireInt(body.seq, "seq");
  const count = requireInt(body.count, "count");
  if (seq !== count) {
    throw new SignedRecordError("checkpoint count must equal seq");
  }
  requireDigest(body.head, "head");
  parseTime(body.issued_at, "issued_at");
}

function signEnvelope(body, schema, keyId, seed, domain, validator) {
  requireString(keyId, "key_id");
  validator(body);
  const signature = signBytes(seed, Buffer.concat([domain, canonicalBytes(body)]));
  return {
    schema,
    body,
    alg: ALGORITHM,
    key_id: keyId,
    sig: encodeBase64url(signature),
  };
}

function verifyEnvelope(envelope, schema, trustedKeys, domain, validator, keyMatch = null) {
  exactKeys(envelope, ["schema", "body", "alg", "key_id", "sig"], "signed record");
  if (envelope.schema !== schema) {
    throw new SignedRecordError(`schema must be '${schema}'`);
  }
  if (envelope.alg !== ALGORITHM) {
    throw new SignedRecordError(`alg must be '${ALGORITHM}'`);
  }
  const keyId = requireString(envelope.key_id, "key_id");
  const body = envelope.body;
  validator(body);
  if (keyMatch !== null && keyId !== body[keyMatch]) {
    throw new SignedRecordError(`key_id must equal ${keyMatch}`);
  }
  const publicKey = keyFromMap(trustedKeys, keyId);
  const signature = decodeBase64url(envelope.sig, "sig");
  const message = Buffer.concat([domain, canonicalBytes(body)]);
  if (!verifyBytes(publicKey, message, signature)) {
    throw new SignedRecordError("signature does not verify");
  }
  return body;
}

function buildCheckpointBody({ ledger, seq, head, issuedAt, count = null }) {
  const body = {
    schema: CHECKPOINT_SCHEMA,
    ledger,
    seq,
    count: count === null ? seq : count,
    head,
    issued_at: issuedAt,
  };
  validateCheckpointBody(body);
  return body;
}

function signCheckpoint(body, keyId, seed) {
  return signEnvelope(
    body,
    SIGNED_CHECKPOINT_SCHEMA,
    keyId,
    seed,
    CHECKPOINT_DOMAIN,
    validateCheckpointBody
  );
}

function verifySignedCheckpoint(envelope, trustedKeys) {
  return verifyEnvelope(
    envelope,
    SIGNED_CHECKPOINT_SCHEMA,
    trustedKeys,
    CHECKPOINT_DOMAIN,
    validateCheckpointBody
  );
}

function verifyCheckpoints(ledgerPath, checkpoints, trustedKeys, { ledgerId, previous = null }) {
  requireString(ledgerId, "ledger_id");
  let summary;
  let hashes;
  try {
    ({ summary, hashes } = verifyLedgerHashes(ledgerPath));
  } catch (error) {
    if (error instanceof LedgerError) {
      throw new SignedRecordError(error.message);
    }
    throw error;
  }

  let pinnedSeq = null;
  let pinnedHead = null;
  if (previous !== null) {
    exactKeys(previous, ["seq", "head"], "previous checkpoint");
    pinnedSeq = requireInt(previous.seq, "previous.seq");
    pinnedHead = requireDigest(previous.head, "previous.head");
    if (pinnedSeq > summary.count) {
      throw new SignedRecordError("ledger is shorter than the previous checkpoint");
    }
  }

  let latest = null;
  for (const envelope of checkpoints) {
    const body = verifySignedCheckpoint(envelope, trustedKeys);
    if (body.ledger !== ledgerId) {
      throw new SignedRecordError("checkpoint ledger does not match");
    }
    if (body.seq > summary.count) {
      throw new SignedRecordError("checkpoint seq is beyond the ledger");
    }
    if (body.head !== hashes[body.seq]) {
      throw new SignedRecordError("checkpoint head does not match ledger");
    }
    if (latest !== null) {
      if (body.seq < latest.seq) {
        throw new SignedRecordError("checkpoint seq must increase");
      }
      if (body.seq === latest.seq && body.head !== latest.head) {
        throw new SignedRecordError("checkpoint seq conflicts with an earlier head");
      }
    }
    if (pinnedSeq !== null) {
      if (body.seq < pinnedSeq) {
        throw new SignedRecordError("checkpoint is older than pinned state");
      }
      if (body.seq === pinnedSeq && body.head !== pinnedHead) {
        throw new SignedRecordError("checkpoint conflicts with pinned head");
      }
    }
    latest = body;
  }

  if (latest === null) {
    if (pinnedSeq === null) {
      throw new SignedRecordError("at least one checkpoint is required");
    }
    if (pinnedSeq > summary.count) {
      throw new SignedRecordError("ledger is shorter than the previous checkpoint");
    }
  }
  return { latest, summary };
}

function validateApprovalBody(body) {
  exactKeys(
    body,
    [
      "schema",
      "request",
      "approval_id",
      "approver_key_id",
      "granted_at",
      "expires_at",
      "single_use",
    ],
    "approval body"
  );
  if (body.schema !== APPROVAL_RECORD_SCHEMA) {
    throw new SignedRecordError(`approval schema must be '${APPROVAL_RECORD_SCHEMA}'`);
  }
  requireDigest(body.request, "request");
  requireString(body.approval_id, "approval_id");
  requireString(body.approver_key_id, "approver_key_id");
  const granted = parseTime(body.granted_at, "granted_at");
  const expires = parseTime(body.expires_at, "expires_at");
  if (expires <= granted) {
    throw new SignedRecordError("expires_at must be after granted_at");
  }
  if (typeof body.single_use !== "boolean") {
    throw new SignedRecordError("single_use must be a boolean");
  }
}

function buildApprovalBody({
  request,
  approvalId,
  approverKeyId,
  grantedAt,
  expiresAt,
  singleUse = true,
}) {
  const body = {
    schema: APPROVAL_RECORD_SCHEMA,
    request,
    approval_id: approvalId,
    approver_key_id: approverKeyId,
    granted_at: grantedAt,
    expires_at: expiresAt,
    single_use: singleUse,
  };
  validateApprovalBody(body);
  return body;
}

function signApproval(body, keyId, seed) {
  validateApprovalBody(body);
  if (keyId !== body.approver_key_id) {
    throw new SignedRecordError("key_id must equal approver_key_id");
  }
  return signEnvelope(
    body,
    SIGNED_APPROVAL_SCHEMA,
    keyId,
    seed,
    APPROVAL_DOMAIN,
    validateApprovalBody
  );
}

function asMilliseconds(value, name) {
  if (value instanceof Date) {
    const ms = value.getTime();
    if (!Number.isFinite(ms)) {
      throw new SignedRecordError(`${name} must be a valid time`);
    }
    return ms;
  }
  return parseTime(value, name);
}

function verifySignedApproval(
  envelope,
  trustedKeys,
  { now, allowedSkewSeconds = 0 }
) {
  if (
    typeof allowedSkewSeconds !== "number" ||
    !Number.isFinite(allowedSkewSeconds) ||
    allowedSkewSeconds < 0 ||
    allowedSkewSeconds > 86400
  ) {
    throw new SignedRecordError(
      "allowed_skew_seconds must be a finite number between 0 and 86400"
    );
  }
  const body = verifyEnvelope(
    envelope,
    SIGNED_APPROVAL_SCHEMA,
    trustedKeys,
    APPROVAL_DOMAIN,
    validateApprovalBody,
    "approver_key_id"
  );
  const current = asMilliseconds(now, "now");
  const skew = allowedSkewSeconds * 1000;
  const granted = parseTime(body.granted_at, "granted_at");
  const expires = parseTime(body.expires_at, "expires_at");
  if (granted > current + skew) {
    throw new SignedRecordError("approval was granted in the future");
  }
  if (expires <= current + skew) {
    throw new SignedRecordError("approval has expired");
  }
  return body;
}

function verifyApprovalForDecision(
  envelope,
  {
    policy,
    action,
    context,
    trustedKeys,
    now,
    allowedSkewSeconds = 0,
    consumed = null,
    authorize = null,
  }
) {
  const decision = decide(policy, action, context);
  if (decision.effect !== "ask") {
    throw new SignedRecordError("decision effect is not ask");
  }
  if (!decision.approval_request) {
    throw new SignedRecordError("decision has no approval_request");
  }
  const body = verifySignedApproval(envelope, trustedKeys, {
    now,
    allowedSkewSeconds,
  });
  if (body.request !== decision.approval_request) {
    throw new SignedRecordError("approval request does not match decision");
  }
  if (authorize !== null && !authorize(body, decision)) {
    throw new SignedRecordError("approver key is not authorized");
  }
  if (body.single_use && consumed !== null && consumed.has(body.approval_id)) {
    throw new SignedRecordError("approval was already consumed");
  }
  return body;
}

module.exports = {
  ALGORITHM,
  APPROVAL_RECORD_SCHEMA,
  CHECKPOINT_SCHEMA,
  SIGNED_APPROVAL_SCHEMA,
  SIGNED_CHECKPOINT_SCHEMA,
  SignedRecordError,
  buildApprovalBody,
  buildCheckpointBody,
  decodeBase64url,
  encodeBase64url,
  encodePublicKey,
  publicKeyFromSeed,
  signApproval,
  signBytes,
  signCheckpoint,
  verifyApprovalForDecision,
  verifyBytes,
  verifyCheckpoints,
  verifySignedApproval,
  verifySignedCheckpoint,
};
