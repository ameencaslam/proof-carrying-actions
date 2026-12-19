//! Canonical JSON and SHA-256 helpers.

use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};
use std::fmt;

pub const GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Raised when a value cannot be encoded as v1 canonical JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalError(pub String);

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CanonicalError {}

fn check_number(number: &Number, path: &str) -> Result<(), CanonicalError> {
    if number.is_f64() {
        return Err(CanonicalError(format!(
            "{path}: floating-point numbers are not supported in v1"
        )));
    }
    if let Some(value) = number.as_i64() {
        if value.abs() > MAX_SAFE_INTEGER {
            return Err(CanonicalError(format!(
                "{path}: integer is outside the safe range supported by this implementation"
            )));
        }
        return Ok(());
    }
    if let Some(value) = number.as_u64() {
        if value > MAX_SAFE_INTEGER as u64 {
            return Err(CanonicalError(format!(
                "{path}: integer is outside the safe range supported by this implementation"
            )));
        }
        return Ok(());
    }
    Err(CanonicalError(format!("{path}: unsupported number value")))
}

/// Validate that a value only uses v1 JSON types and safe integers.
pub fn check_json_value(value: &Value) -> Result<(), CanonicalError> {
    check_value(value, "$")
}

fn check_value(value: &Value, path: &str) -> Result<(), CanonicalError> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Number(number) => check_number(number, path),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                check_value(item, &format!("{path}[{index}]"))?;
            }
            Ok(())
        }
        Value::Object(object) => {
            for (key, item) in object {
                check_value(item, &format!("{path}.{key}"))?;
            }
            Ok(())
        }
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out.push('"');
}

fn write_value(value: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => {
            if number.is_f64() {
                return Err(CanonicalError(
                    "floating-point numbers are not supported in v1".to_string(),
                ));
            }
            if let Some(value) = number.as_i64() {
                if value.abs() > MAX_SAFE_INTEGER {
                    return Err(CanonicalError(
                        "integer is outside the safe range supported by this implementation"
                            .to_string(),
                    ));
                }
                out.push_str(&value.to_string());
            } else if let Some(value) = number.as_u64() {
                if value > MAX_SAFE_INTEGER as u64 {
                    return Err(CanonicalError(
                        "integer is outside the safe range supported by this implementation"
                            .to_string(),
                    ));
                }
                out.push_str(&value.to_string());
            } else {
                return Err(CanonicalError("unsupported number value".to_string()));
            }
        }
        Value::String(text) => write_string(text, out),
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(object) => {
            write_object(object, out)?;
        }
    }
    Ok(())
}

fn write_object(object: &Map<String, Value>, out: &mut String) -> Result<(), CanonicalError> {
    let mut keys: Vec<&String> = object.keys().collect();
    keys.sort();
    out.push('{');
    for (index, key) in keys.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_string(key, out);
        out.push(':');
        write_value(&object[*key], out)?;
    }
    out.push('}');
    Ok(())
}

/// Return canonical JSON text for a value.
pub fn canonical_string(value: &Value) -> Result<String, CanonicalError> {
    check_json_value(value)?;
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out)
}

/// Return canonical JSON UTF-8 bytes for a value.
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    Ok(canonical_string(value)?.into_bytes())
}

/// Return a prefixed SHA-256 digest of canonical JSON for a value.
pub fn digest(value: &Value) -> Result<String, CanonicalError> {
    let bytes = canonical_bytes(value)?;
    let hash = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for byte in hash {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    Ok(hex)
}
