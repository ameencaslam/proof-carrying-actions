//! Append-only hash-chained decision receipts.

use crate::canonical::{canonical_string, digest, CanonicalError, GENESIS_HASH};
use serde_json::{Map, Value};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub const RECEIPT_SCHEMA: &str = "pca.receipt.v1";

/// Raised when a ledger file is missing or fails verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerError(pub String);

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LedgerError {}

fn io_error(error: std::io::Error) -> LedgerError {
    if error.kind() == std::io::ErrorKind::NotFound {
        LedgerError("ledger file not found".to_string())
    } else {
        LedgerError(error.to_string())
    }
}

/// Verified ledger summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerSummary {
    pub schema: &'static str,
    pub valid: bool,
    pub count: usize,
    pub head: String,
}

impl LedgerSummary {
    pub fn to_value(&self) -> Value {
        let mut object = Map::new();
        object.insert("schema".to_string(), Value::String(self.schema.to_string()));
        object.insert("valid".to_string(), Value::Bool(self.valid));
        object.insert("count".to_string(), Value::from(self.count as u64));
        object.insert("head".to_string(), Value::String(self.head.clone()));
        Value::Object(object)
    }
}

fn read_receipts(path: &Path) -> Result<Vec<Value>, LedgerError> {
    let text = fs::read_to_string(path).map_err(io_error)?;
    let mut receipts = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        if raw.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(raw) {
            Ok(receipt) => receipts.push(receipt),
            Err(error) => {
                return Err(LedgerError(format!(
                    "line {}: invalid JSON: {error}",
                    index + 1
                )));
            }
        }
    }
    Ok(receipts)
}

fn receipt_body(receipt: &Map<String, Value>) -> Value {
    let mut body = Map::new();
    for key in ["schema", "seq", "prev", "decision"] {
        body.insert(
            key.to_string(),
            receipt.get(key).cloned().unwrap_or(Value::Null),
        );
    }
    Value::Object(body)
}

/// Append a decision as the next receipt and return the stored receipt.
pub fn append_receipt(path: impl AsRef<Path>, decision: &Value) -> Result<Value, LedgerError> {
    if !decision.is_object() {
        return Err(LedgerError("decision must be an object".to_string()));
    }
    let path = path.as_ref();
    let mut prev = GENESIS_HASH.to_string();
    let mut seq = 1u64;
    if let Ok(metadata) = fs::metadata(path) {
        if metadata.len() > 0 {
            let summary = verify_ledger(path)?;
            prev = summary.head;
            seq = summary.count as u64 + 1;
        }
    }

    let mut receipt = Map::new();
    receipt.insert(
        "schema".to_string(),
        Value::String(RECEIPT_SCHEMA.to_string()),
    );
    receipt.insert("seq".to_string(), Value::from(seq));
    receipt.insert("prev".to_string(), Value::String(prev));
    receipt.insert("decision".to_string(), decision.clone());
    let hash = digest(&Value::Object(receipt.clone()))
        .map_err(|error| LedgerError(format!("cannot encode receipt: {error}")))?;
    receipt.insert("hash".to_string(), Value::String(hash));
    let receipt_value = Value::Object(receipt);

    let line = canonical_string(&receipt_value)
        .map_err(|error| LedgerError(format!("cannot encode receipt: {error}")))?;
    let needs_newline = match fs::read(path) {
        Ok(bytes) => !bytes.is_empty() && !bytes.ends_with(b"\n"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(io_error(error)),
    };
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(io_error)?;
    if needs_newline {
        file.write_all(b"\n").map_err(io_error)?;
    }
    file.write_all(line.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .map_err(io_error)?;
    Ok(receipt_value)
}

/// Verify a ledger and return its summary plus hashes indexed by seq.
pub fn verify_ledger_hashes(
    path: impl AsRef<Path>,
) -> Result<(LedgerSummary, Vec<String>), LedgerError> {
    let path = path.as_ref();
    if !path.exists() {
        return Err(LedgerError("ledger file not found".to_string()));
    }
    let receipts = read_receipts(path)?;
    let mut prev = GENESIS_HASH.to_string();
    let mut hashes = vec![GENESIS_HASH.to_string()];
    for (index, receipt) in receipts.iter().enumerate() {
        let line = index + 1;
        let Some(object) = receipt.as_object() else {
            return Err(LedgerError(format!(
                "line {line}: receipt must be an object"
            )));
        };
        if object.get("schema").and_then(Value::as_str) != Some(RECEIPT_SCHEMA) {
            return Err(LedgerError(format!(
                "line {line}: schema must be '{RECEIPT_SCHEMA}'"
            )));
        }
        if object.get("seq").and_then(Value::as_u64) != Some(line as u64)
            || object.get("seq").is_some_and(Value::is_string)
        {
            return Err(LedgerError(format!("line {line}: seq must equal {line}")));
        }
        if object.get("prev").and_then(Value::as_str) != Some(prev.as_str()) {
            return Err(LedgerError(format!(
                "line {line}: prev hash does not match chain"
            )));
        }
        if !object.get("decision").is_some_and(Value::is_object) {
            return Err(LedgerError(format!(
                "line {line}: decision must be an object"
            )));
        }
        let expected_hash = digest(&receipt_body(object)).map_err(|CanonicalError(message)| {
            LedgerError(format!("line {line}: cannot encode receipt: {message}"))
        })?;
        if object.get("hash").and_then(Value::as_str) != Some(expected_hash.as_str()) {
            return Err(LedgerError(format!(
                "line {line}: hash does not match receipt"
            )));
        }
        prev = expected_hash;
        hashes.push(prev.clone());
    }
    let summary = LedgerSummary {
        schema: "pca.ledger.v1",
        valid: true,
        count: receipts.len(),
        head: prev,
    };
    Ok((summary, hashes))
}

/// Verify sequence, chain links and receipt hashes.
pub fn verify_ledger(path: impl AsRef<Path>) -> Result<LedgerSummary, LedgerError> {
    Ok(verify_ledger_hashes(path)?.0)
}
