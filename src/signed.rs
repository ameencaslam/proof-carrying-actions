//! Host-side signed checkpoint and approval helpers.
//!
//! These helpers sit outside the pure decision core. They use canonical JSON,
//! Ed25519 signatures, explicit time and caller-owned trusted keys. They do not
//! load keys, read the clock, write files or keep replay state.

use crate::canonical::{canonical_bytes, CanonicalError};
use crate::engine::decide;
use crate::ledger::{verify_ledger_hashes, LedgerSummary};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fmt;
use std::path::Path;

pub const CHECKPOINT_SCHEMA: &str = "pca.checkpoint.v1";
pub const SIGNED_CHECKPOINT_SCHEMA: &str = "pca.signed_checkpoint.v1";
pub const APPROVAL_RECORD_SCHEMA: &str = "pca.approval_record.v1";
pub const SIGNED_APPROVAL_SCHEMA: &str = "pca.signed_approval.v1";
pub const ALGORITHM: &str = "ed25519";

const SIGNATURE_PREFIX: &str = "base64url:";
const CHECKPOINT_DOMAIN: &[u8] = b"pca.signed_checkpoint.v1\n";
const APPROVAL_DOMAIN: &[u8] = b"pca.signed_approval.v1\n";
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Raised when a signed checkpoint or approval is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRecordError(pub String);

impl fmt::Display for SignedRecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignedRecordError {}

fn signed_error(message: impl Into<String>) -> SignedRecordError {
    SignedRecordError(message.into())
}

fn require_string<'a>(value: Option<&'a Value>, name: &str) -> Result<&'a str, SignedRecordError> {
    match value.and_then(Value::as_str) {
        Some(text) if !text.is_empty() => Ok(text),
        _ => Err(signed_error(format!("{name} must be a non-empty string"))),
    }
}

fn require_int(value: Option<&Value>, name: &str) -> Result<u64, SignedRecordError> {
    let Some(value) = value else {
        return Err(signed_error(format!(
            "{name} must be a non-negative integer"
        )));
    };
    let Some(number) = value.as_number() else {
        return Err(signed_error(format!(
            "{name} must be a non-negative integer"
        )));
    };
    if number.is_f64() {
        return Err(signed_error(format!(
            "{name} must be a non-negative integer"
        )));
    }
    let parsed = if let Some(value) = number.as_u64() {
        value
    } else if let Some(value) = number.as_i64() {
        if value < 0 {
            return Err(signed_error(format!(
                "{name} must be a non-negative integer"
            )));
        }
        value as u64
    } else {
        return Err(signed_error(format!(
            "{name} must be a non-negative integer"
        )));
    };
    if parsed > MAX_SAFE_INTEGER {
        return Err(signed_error(format!(
            "{name} must be a non-negative integer"
        )));
    }
    Ok(parsed)
}

fn is_digest(text: &str) -> bool {
    let Some(hex) = text.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn require_digest<'a>(value: Option<&'a Value>, name: &str) -> Result<&'a str, SignedRecordError> {
    match value.and_then(Value::as_str) {
        Some(text) if is_digest(text) => Ok(text),
        _ => Err(signed_error(format!("{name} must be a sha256 digest"))),
    }
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn parse_fixed_digits(text: &str, start: usize, len: usize) -> Option<i64> {
    let slice = text.get(start..start + len)?;
    if !slice.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    slice.parse::<i64>().ok()
}

fn parse_time(value: Option<&Value>, name: &str) -> Result<i128, SignedRecordError> {
    let text = require_string(value, name)
        .map_err(|_| signed_error(format!("{name} must be an RFC 3339 timestamp")))?;
    parse_time_str(text)
        .ok_or_else(|| signed_error(format!("{name} must be an RFC 3339 timestamp")))
}

pub(crate) fn parse_time_str(text: &str) -> Option<i128> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = parse_fixed_digits(text, 0, 4)?;
    let month = parse_fixed_digits(text, 5, 2)?;
    let day = parse_fixed_digits(text, 8, 2)?;
    let hour = parse_fixed_digits(text, 11, 2)?;
    let minute = parse_fixed_digits(text, 14, 2)?;
    let second = parse_fixed_digits(text, 17, 2)?;
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut index = 19usize;
    let mut fraction_ns: i128 = 0;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return None;
        }
        let digits = &text[start..index];
        let mut value = 0i128;
        let mut count = 0usize;
        for byte in digits.bytes() {
            if count < 9 {
                value = value * 10 + (byte - b'0') as i128;
                count += 1;
            }
        }
        while count < 9 {
            value *= 10;
            count += 1;
        }
        fraction_ns = value;
    }

    let offset_seconds: i64 = match bytes.get(index) {
        Some(b'Z') => {
            index += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            let sign = if *sign == b'+' { 1 } else { -1 };
            if bytes.len() != index + 6 || bytes[index + 3] != b':' {
                return None;
            }
            let offset_hour = parse_fixed_digits(text, index + 1, 2)?;
            let offset_minute = parse_fixed_digits(text, index + 4, 2)?;
            if offset_hour > 23 || offset_minute > 59 {
                return None;
            }
            sign * (offset_hour * 3600 + offset_minute * 60)
        }
        _ => return None,
    };
    if index != bytes.len() {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let local_seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    let utc_seconds = local_seconds - offset_seconds;
    Some(utc_seconds as i128 * 1_000_000_000 + fraction_ns)
}

/// Encode bytes as base64url without padding.
pub fn encode_base64url(data: &[u8]) -> String {
    let mut out = String::with_capacity(SIGNATURE_PREFIX.len() + (data.len() * 4).div_ceil(3));
    out.push_str(SIGNATURE_PREFIX);
    let mut chunks = data.chunks_exact(3);
    for chunk in &mut chunks {
        let value = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | chunk[2] as u32;
        out.push(BASE64URL[((value >> 18) & 63) as usize] as char);
        out.push(BASE64URL[((value >> 12) & 63) as usize] as char);
        out.push(BASE64URL[((value >> 6) & 63) as usize] as char);
        out.push(BASE64URL[(value & 63) as usize] as char);
    }
    match chunks.remainder() {
        [first] => {
            let value = (*first as u32) << 16;
            out.push(BASE64URL[((value >> 18) & 63) as usize] as char);
            out.push(BASE64URL[((value >> 12) & 63) as usize] as char);
        }
        [first, second] => {
            let value = ((*first as u32) << 16) | ((*second as u32) << 8);
            out.push(BASE64URL[((value >> 18) & 63) as usize] as char);
            out.push(BASE64URL[((value >> 12) & 63) as usize] as char);
            out.push(BASE64URL[((value >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Decode a base64url string with the required prefix.
pub fn decode_base64url(text: &str, name: &str) -> Result<Vec<u8>, SignedRecordError> {
    let Some(payload) = text.strip_prefix(SIGNATURE_PREFIX) else {
        return Err(signed_error(format!(
            "{name} must start with {SIGNATURE_PREFIX}"
        )));
    };
    if payload.is_empty() || payload.contains('=') {
        return Err(signed_error(format!("{name} must be unpadded base64url")));
    }
    let mut values = Vec::with_capacity(payload.len());
    for ch in payload.chars() {
        let Some(index) = BASE64URL.iter().position(|&b| b as char == ch) else {
            return Err(signed_error(format!("{name} is not valid base64url")));
        };
        values.push(index as u32);
    }
    if values.len() % 4 == 1 {
        return Err(signed_error(format!("{name} is not valid base64url")));
    }
    let mut out = Vec::with_capacity(values.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for value in values {
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 && buffer & ((1 << bits) - 1) != 0 {
        return Err(signed_error(format!("{name} is not valid base64url")));
    }
    if encode_base64url(&out) != text {
        return Err(signed_error(format!("{name} is not valid base64url")));
    }
    Ok(out)
}

/// Encode a 32-byte Ed25519 public key for a trusted-key map.
pub fn encode_public_key(public: &[u8]) -> Result<String, SignedRecordError> {
    if public.len() != 32 {
        return Err(signed_error("Ed25519 public key must be 32 bytes"));
    }
    Ok(encode_base64url(public))
}

/// Derive the 32-byte Ed25519 public key from a 32-byte seed.
pub fn public_key_from_seed(seed: &[u8]) -> Result<[u8; 32], SignedRecordError> {
    let seed_array: [u8; 32] = seed
        .try_into()
        .map_err(|_| signed_error("Ed25519 seed must be 32 bytes"))?;
    let signing_key = SigningKey::from_bytes(&seed_array);
    Ok(signing_key.verifying_key().to_bytes())
}

/// Sign bytes with a 32-byte Ed25519 seed.
pub fn sign_bytes(seed: &[u8], message: &[u8]) -> Result<[u8; 64], SignedRecordError> {
    let seed_array: [u8; 32] = seed
        .try_into()
        .map_err(|_| signed_error("Ed25519 seed must be 32 bytes"))?;
    let signing_key = SigningKey::from_bytes(&seed_array);
    Ok(signing_key.sign(message).to_bytes())
}

/// Verify an Ed25519 signature over bytes.
pub fn verify_bytes(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(public_array) = <[u8; 32]>::try_from(public_key) else {
        return false;
    };
    let Ok(signature_array) = <[u8; 64]>::try_from(signature) else {
        return false;
    };
    let Ok(verifying_key) = VerifyingKey::from_bytes(&public_array) else {
        return false;
    };
    let signature = Signature::from_bytes(&signature_array);
    verifying_key.verify(message, &signature).is_ok()
}

fn trusted_key(value: &Value, key_id: &str) -> Result<[u8; 32], SignedRecordError> {
    let encoded = match value {
        Value::String(text) => text.as_str(),
        Value::Object(object) => object
            .get("public_key")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                signed_error(format!(
                    "trusted key {key_id} must start with {SIGNATURE_PREFIX}"
                ))
            })?,
        _ => {
            return Err(signed_error(format!(
                "trusted key {key_id} must start with {SIGNATURE_PREFIX}"
            )))
        }
    };
    let bytes = decode_base64url(encoded, &format!("trusted key {key_id}"))?;
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| signed_error(format!("trusted key {key_id} must be 32 bytes")))?;
    Ok(key)
}

fn key_from_map(
    trusted_keys: &Map<String, Value>,
    key_id: &str,
) -> Result<[u8; 32], SignedRecordError> {
    if key_id.is_empty() {
        return Err(signed_error("key_id must be a non-empty string"));
    }
    let Some(value) = trusted_keys.get(key_id) else {
        return Err(signed_error(format!("unknown key_id '{key_id}'")));
    };
    trusted_key(value, key_id)
}

fn exact_keys(
    object: &Map<String, Value>,
    expected: &[&str],
    label: &str,
) -> Result<(), SignedRecordError> {
    if object.len() != expected.len() || expected.iter().any(|key| !object.contains_key(*key)) {
        return Err(signed_error(format!(
            "{label} has unexpected or missing fields"
        )));
    }
    Ok(())
}

fn canonical_message(domain: &[u8], body: &Value) -> Result<Vec<u8>, SignedRecordError> {
    let bytes =
        canonical_bytes(body).map_err(|CanonicalError(message)| SignedRecordError(message))?;
    let mut message = Vec::with_capacity(domain.len() + bytes.len());
    message.extend_from_slice(domain);
    message.extend_from_slice(&bytes);
    Ok(message)
}

fn sign_envelope(
    body: &Value,
    schema: &str,
    key_id: &str,
    seed: &[u8],
    domain: &[u8],
    validator: fn(&Value) -> Result<(), SignedRecordError>,
) -> Result<Value, SignedRecordError> {
    if key_id.is_empty() {
        return Err(signed_error("key_id must be a non-empty string"));
    }
    validator(body)?;
    let message = canonical_message(domain, body)?;
    let signature = sign_bytes(seed, &message)?;
    let mut envelope = Map::new();
    envelope.insert("schema".to_string(), Value::String(schema.to_string()));
    envelope.insert("body".to_string(), body.clone());
    envelope.insert("alg".to_string(), Value::String(ALGORITHM.to_string()));
    envelope.insert("key_id".to_string(), Value::String(key_id.to_string()));
    envelope.insert(
        "sig".to_string(),
        Value::String(encode_base64url(&signature)),
    );
    Ok(Value::Object(envelope))
}

fn verify_envelope(
    envelope: &Value,
    schema: &str,
    trusted_keys: &Map<String, Value>,
    domain: &[u8],
    validator: fn(&Value) -> Result<(), SignedRecordError>,
    key_match: Option<&str>,
) -> Result<Value, SignedRecordError> {
    let Some(object) = envelope.as_object() else {
        return Err(signed_error("signed record must be an object"));
    };
    exact_keys(
        object,
        &["schema", "body", "alg", "key_id", "sig"],
        "signed record",
    )?;
    if object.get("schema").and_then(Value::as_str) != Some(schema) {
        return Err(signed_error(format!("schema must be '{schema}'")));
    }
    if object.get("alg").and_then(Value::as_str) != Some(ALGORITHM) {
        return Err(signed_error(format!("alg must be '{ALGORITHM}'")));
    }
    let key_id = require_string(object.get("key_id"), "key_id")?;
    let Some(body) = object.get("body") else {
        return Err(signed_error(
            "signed record has unexpected or missing fields",
        ));
    };
    validator(body)?;
    if let Some(key_match) = key_match {
        if body.get(key_match).and_then(Value::as_str) != Some(key_id) {
            return Err(signed_error(format!("key_id must equal {key_match}")));
        }
    }
    let public_key = key_from_map(trusted_keys, key_id)?;
    let Some(sig_value) = object.get("sig").and_then(Value::as_str) else {
        return Err(signed_error("sig must start with base64url:"));
    };
    let signature = decode_base64url(sig_value, "sig")?;
    let message = canonical_message(domain, body)?;
    if !verify_bytes(&public_key, &message, &signature) {
        return Err(signed_error("signature does not verify"));
    }
    Ok(body.clone())
}

fn validate_checkpoint_body(body: &Value) -> Result<(), SignedRecordError> {
    let Some(object) = body.as_object() else {
        return Err(signed_error("checkpoint body must be an object"));
    };
    exact_keys(
        object,
        &["schema", "ledger", "seq", "count", "head", "issued_at"],
        "checkpoint body",
    )?;
    if object.get("schema").and_then(Value::as_str) != Some(CHECKPOINT_SCHEMA) {
        return Err(signed_error(format!(
            "checkpoint schema must be '{CHECKPOINT_SCHEMA}'"
        )));
    }
    require_string(object.get("ledger"), "ledger")?;
    let seq = require_int(object.get("seq"), "seq")?;
    let count = require_int(object.get("count"), "count")?;
    if seq != count {
        return Err(signed_error("checkpoint count must equal seq"));
    }
    require_digest(object.get("head"), "head")?;
    parse_time(object.get("issued_at"), "issued_at")?;
    Ok(())
}

/// Build and validate an unsigned checkpoint body.
pub fn build_checkpoint_body(
    ledger: &str,
    seq: u64,
    count: Option<u64>,
    head: &str,
    issued_at: &str,
) -> Result<Value, SignedRecordError> {
    let mut object = Map::new();
    object.insert(
        "schema".to_string(),
        Value::String(CHECKPOINT_SCHEMA.to_string()),
    );
    object.insert("ledger".to_string(), Value::String(ledger.to_string()));
    object.insert("seq".to_string(), Value::from(seq));
    object.insert("count".to_string(), Value::from(count.unwrap_or(seq)));
    object.insert("head".to_string(), Value::String(head.to_string()));
    object.insert(
        "issued_at".to_string(),
        Value::String(issued_at.to_string()),
    );
    let body = Value::Object(object);
    validate_checkpoint_body(&body)?;
    Ok(body)
}

/// Sign a checkpoint body and return the envelope.
pub fn sign_checkpoint(
    body: &Value,
    key_id: &str,
    seed: &[u8],
) -> Result<Value, SignedRecordError> {
    sign_envelope(
        body,
        SIGNED_CHECKPOINT_SCHEMA,
        key_id,
        seed,
        CHECKPOINT_DOMAIN,
        validate_checkpoint_body,
    )
}

/// Verify a signed checkpoint envelope and return its body.
pub fn verify_signed_checkpoint(
    envelope: &Value,
    trusted_keys: &Map<String, Value>,
) -> Result<Value, SignedRecordError> {
    verify_envelope(
        envelope,
        SIGNED_CHECKPOINT_SCHEMA,
        trusted_keys,
        CHECKPOINT_DOMAIN,
        validate_checkpoint_body,
        None,
    )
}

/// Verify signed checkpoints against a ledger and optional pinning state.
pub fn verify_checkpoints(
    ledger_path: impl AsRef<Path>,
    checkpoints: &[Value],
    trusted_keys: &Map<String, Value>,
    ledger_id: &str,
    previous: Option<&Value>,
) -> Result<(Option<Value>, LedgerSummary), SignedRecordError> {
    if ledger_id.is_empty() {
        return Err(signed_error("ledger_id must be a non-empty string"));
    }
    let (summary, hashes) =
        verify_ledger_hashes(ledger_path).map_err(|error| SignedRecordError(error.0))?;

    let mut pinned_seq: Option<u64> = None;
    let mut pinned_head: Option<String> = None;
    if let Some(previous) = previous {
        let Some(object) = previous.as_object() else {
            return Err(signed_error("previous checkpoint must be an object"));
        };
        let seq = require_int(object.get("seq"), "previous.seq")?;
        let head = require_digest(object.get("head"), "previous.head")?.to_string();
        if seq > summary.count as u64 {
            return Err(signed_error(
                "ledger is shorter than the previous checkpoint",
            ));
        }
        pinned_seq = Some(seq);
        pinned_head = Some(head);
    }

    let mut latest: Option<Value> = None;
    let mut latest_seq: Option<u64> = None;
    let mut latest_head: Option<String> = None;
    for envelope in checkpoints {
        let body = verify_signed_checkpoint(envelope, trusted_keys)?;
        if body.get("ledger").and_then(Value::as_str) != Some(ledger_id) {
            return Err(signed_error("checkpoint ledger does not match"));
        }
        let seq = require_int(body.get("seq"), "seq")?;
        if seq > summary.count as u64 {
            return Err(signed_error("checkpoint seq is beyond the ledger"));
        }
        let head = require_digest(body.get("head"), "head")?.to_string();
        if head != hashes[seq as usize] {
            return Err(signed_error("checkpoint head does not match ledger"));
        }
        if let (Some(previous_seq), Some(previous_head)) = (latest_seq, latest_head.as_ref()) {
            if seq < previous_seq {
                return Err(signed_error("checkpoint seq must increase"));
            }
            if seq == previous_seq && head != *previous_head {
                return Err(signed_error(
                    "checkpoint seq conflicts with an earlier head",
                ));
            }
        }
        if let (Some(seq_pin), Some(head_pin)) = (pinned_seq, pinned_head.as_ref()) {
            if seq < seq_pin {
                return Err(signed_error("checkpoint is older than pinned state"));
            }
            if seq == seq_pin && head != *head_pin {
                return Err(signed_error("checkpoint conflicts with pinned head"));
            }
        }
        latest = Some(body);
        latest_seq = Some(seq);
        latest_head = Some(head);
    }

    if latest.is_none() && pinned_seq.is_none() {
        return Err(signed_error("at least one checkpoint is required"));
    }
    Ok((latest, summary))
}

fn validate_approval_body(body: &Value) -> Result<(), SignedRecordError> {
    let Some(object) = body.as_object() else {
        return Err(signed_error("approval body must be an object"));
    };
    exact_keys(
        object,
        &[
            "schema",
            "request",
            "approval_id",
            "approver_key_id",
            "granted_at",
            "expires_at",
            "single_use",
        ],
        "approval body",
    )?;
    if object.get("schema").and_then(Value::as_str) != Some(APPROVAL_RECORD_SCHEMA) {
        return Err(signed_error(format!(
            "approval schema must be '{APPROVAL_RECORD_SCHEMA}'"
        )));
    }
    require_digest(object.get("request"), "request")?;
    require_string(object.get("approval_id"), "approval_id")?;
    require_string(object.get("approver_key_id"), "approver_key_id")?;
    let granted = parse_time(object.get("granted_at"), "granted_at")?;
    let expires = parse_time(object.get("expires_at"), "expires_at")?;
    if expires <= granted {
        return Err(signed_error("expires_at must be after granted_at"));
    }
    if !object.get("single_use").is_some_and(Value::is_boolean) {
        return Err(signed_error("single_use must be a boolean"));
    }
    Ok(())
}

/// Build and validate an unsigned approval body.
pub fn build_approval_body(
    request: &str,
    approval_id: &str,
    approver_key_id: &str,
    granted_at: &str,
    expires_at: &str,
    single_use: bool,
) -> Result<Value, SignedRecordError> {
    let mut object = Map::new();
    object.insert(
        "schema".to_string(),
        Value::String(APPROVAL_RECORD_SCHEMA.to_string()),
    );
    object.insert("request".to_string(), Value::String(request.to_string()));
    object.insert(
        "approval_id".to_string(),
        Value::String(approval_id.to_string()),
    );
    object.insert(
        "approver_key_id".to_string(),
        Value::String(approver_key_id.to_string()),
    );
    object.insert(
        "granted_at".to_string(),
        Value::String(granted_at.to_string()),
    );
    object.insert(
        "expires_at".to_string(),
        Value::String(expires_at.to_string()),
    );
    object.insert("single_use".to_string(), Value::Bool(single_use));
    let body = Value::Object(object);
    validate_approval_body(&body)?;
    Ok(body)
}

/// Sign an approval body. key_id must equal body.approver_key_id.
pub fn sign_approval(body: &Value, key_id: &str, seed: &[u8]) -> Result<Value, SignedRecordError> {
    validate_approval_body(body)?;
    if body.get("approver_key_id").and_then(Value::as_str) != Some(key_id) {
        return Err(signed_error("key_id must equal approver_key_id"));
    }
    sign_envelope(
        body,
        SIGNED_APPROVAL_SCHEMA,
        key_id,
        seed,
        APPROVAL_DOMAIN,
        validate_approval_body,
    )
}

/// Verify signature, key binding and time bounds on a signed approval.
pub fn verify_signed_approval(
    envelope: &Value,
    trusted_keys: &Map<String, Value>,
    now: &str,
    allowed_skew_seconds: f64,
) -> Result<Value, SignedRecordError> {
    if !allowed_skew_seconds.is_finite()
        || allowed_skew_seconds < 0.0
        || allowed_skew_seconds > 86_400.0
    {
        return Err(signed_error(
            "allowed_skew_seconds must be a finite number between 0 and 86400",
        ));
    }
    let body = verify_envelope(
        envelope,
        SIGNED_APPROVAL_SCHEMA,
        trusted_keys,
        APPROVAL_DOMAIN,
        validate_approval_body,
        Some("approver_key_id"),
    )?;
    let current =
        parse_time_str(now).ok_or_else(|| signed_error("now must be an RFC 3339 timestamp"))?;
    let skew_ns = (allowed_skew_seconds * 1_000_000_000.0) as i128;
    let granted = parse_time(body.get("granted_at"), "granted_at")?;
    let expires = parse_time(body.get("expires_at"), "expires_at")?;
    if granted > current + skew_ns {
        return Err(signed_error("approval was granted in the future"));
    }
    if expires <= current + skew_ns {
        return Err(signed_error("approval has expired"));
    }
    Ok(body)
}

/// Optional host callback that authorizes an approver key for a decision.
pub type AuthorizeFn<'a> = &'a dyn Fn(&Value, &Value) -> bool;

/// Parameters for verifying an approval against a freshly recomputed decision.
pub struct ApprovalCheck<'a> {
    pub policy: &'a Value,
    pub action: &'a Value,
    pub context: Option<&'a Value>,
    pub trusted_keys: &'a Map<String, Value>,
    pub now: &'a str,
    pub allowed_skew_seconds: f64,
    pub consumed: Option<&'a HashSet<String>>,
    pub authorize: Option<AuthorizeFn<'a>>,
}

/// Verify an approval against a freshly recomputed ask decision.
pub fn verify_approval_for_decision(
    envelope: &Value,
    check: &ApprovalCheck<'_>,
) -> Result<Value, SignedRecordError> {
    let decision = decide(check.policy, check.action, check.context)
        .map_err(|error| SignedRecordError(error.0))?;
    if decision.get("effect").and_then(Value::as_str) != Some("ask") {
        return Err(signed_error("decision effect is not ask"));
    }
    let Some(request) = decision.get("approval_request").and_then(Value::as_str) else {
        return Err(signed_error("decision has no approval_request"));
    };
    let body = verify_signed_approval(
        envelope,
        check.trusted_keys,
        check.now,
        check.allowed_skew_seconds,
    )?;
    if body.get("request").and_then(Value::as_str) != Some(request) {
        return Err(signed_error("approval request does not match decision"));
    }
    if let Some(authorize) = check.authorize {
        if !authorize(&body, &decision) {
            return Err(signed_error("approver key is not authorized"));
        }
    }
    if body.get("single_use").and_then(Value::as_bool) == Some(true) {
        if let (Some(consumed), Some(approval_id)) = (
            check.consumed,
            body.get("approval_id").and_then(Value::as_str),
        ) {
            if consumed.contains(approval_id) {
                return Err(signed_error("approval was already consumed"));
            }
        }
    }
    Ok(body)
}
