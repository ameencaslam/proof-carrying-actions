//! Command-line interface for the Rust implementation.

use crate::canonical::canonical_string;
use crate::engine::decide;
use crate::ledger::{append_receipt, verify_ledger, verify_ledger_hashes};
use crate::policy::Policy;
use crate::schema::{validate_policy, validate_request, ERROR_SCHEMA};
use crate::signed::{
    build_approval_body, build_checkpoint_body, decode_base64url, encode_public_key,
    public_key_from_seed, sign_approval, sign_checkpoint, verify_approval_for_decision,
    verify_checkpoints, ApprovalCheck,
};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufRead, Write};
use std::time::{SystemTime, UNIX_EPOCH};

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 2;

#[derive(Debug)]
struct CliError(String);

impl CliError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

fn error_value(message: &str) -> Value {
    let mut object = Map::new();
    object.insert(
        "schema".to_string(),
        Value::String(ERROR_SCHEMA.to_string()),
    );
    object.insert("error".to_string(), Value::String(message.to_string()));
    Value::Object(object)
}

fn emit_error(message: &str) {
    let value = error_value(message);
    let text = canonical_string(&value).unwrap_or_else(|_| {
        format!("{{\"error\":\"internal error\",\"schema\":\"{ERROR_SCHEMA}\"}}")
    });
    let _ = writeln!(io::stderr(), "{text}");
}

fn pretty_json(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "null".to_string())
}

fn read_json_file(path: &str) -> Result<Value, CliError> {
    let text = fs::read_to_string(path).map_err(|error| CliError::new(error.to_string()))?;
    serde_json::from_str(&text).map_err(|error| CliError::new(error.to_string()))
}

fn read_object_file(path: &str) -> Result<Map<String, Value>, CliError> {
    match read_json_file(path)? {
        Value::Object(object) => Ok(object),
        _ => Err(CliError::new(format!("{path}: must be a JSON object"))),
    }
}

fn read_seed(path: &str) -> Result<Vec<u8>, CliError> {
    let text = fs::read_to_string(path)
        .map_err(|error| CliError::new(error.to_string()))?
        .trim()
        .to_string();
    let seed = if text.starts_with("base64url:") {
        decode_base64url(&text, "seed").map_err(|error| CliError::new(error.0))?
    } else {
        let text = text.strip_prefix("0x").unwrap_or(&text);
        if text.is_empty()
            || text.len() % 2 != 0
            || !text.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(CliError::new("seed must be hex or base64url"));
        }
        let mut bytes = Vec::with_capacity(text.len() / 2);
        for index in (0..text.len()).step_by(2) {
            let byte = u8::from_str_radix(&text[index..index + 2], 16)
                .map_err(|_| CliError::new("seed must be hex or base64url"))?;
            bytes.push(byte);
        }
        bytes
    };
    if seed.len() != 32 {
        return Err(CliError::new("seed must be 32 bytes"));
    }
    Ok(seed)
}

fn read_envelopes(path: &str) -> Result<Vec<Value>, CliError> {
    let text = fs::read_to_string(path).map_err(|error| CliError::new(error.to_string()))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return match value {
            Value::Array(items) => Ok(items),
            other => Ok(vec![other]),
        };
    }
    let mut envelopes = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value = serde_json::from_str::<Value>(line)
            .map_err(|error| CliError::new(format!("line {}: invalid JSON: {error}", index + 1)))?;
        envelopes.push(value);
    }
    Ok(envelopes)
}

fn parse_options(
    args: &[String],
    allowed: &[&str],
    flags: &[&str],
) -> Result<HashMap<String, String>, CliError> {
    let mut options = HashMap::new();
    let mut index = 0usize;
    while index < args.len() {
        let arg = &args[index];
        let Some(key) = arg.strip_prefix("--") else {
            return Err(CliError::new(format!("unexpected argument '{arg}'")));
        };
        if flags.contains(&key) {
            options.insert(key.to_string(), "true".to_string());
            index += 1;
            continue;
        }
        if !allowed.contains(&key) {
            return Err(CliError::new(format!("unknown option '--{key}'")));
        }
        if index + 1 >= args.len() {
            return Err(CliError::new(format!("option '--{key}' needs a value")));
        }
        options.insert(key.to_string(), args[index + 1].clone());
        index += 2;
    }
    Ok(options)
}

fn required<'a>(options: &'a HashMap<String, String>, name: &str) -> Result<&'a str, CliError> {
    options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| CliError::new(format!("missing required option '--{name}'")))
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (
        year + if month <= 2 { 1 } else { 0 },
        month as u32,
        day as u32,
    )
}

fn now_utc() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = day_seconds / 3600;
    let minute = (day_seconds % 3600) / 60;
    let second = day_seconds % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn load_context(options: &HashMap<String, String>) -> Result<Value, CliError> {
    match options.get("context") {
        Some(path) => read_json_file(path),
        None => Ok(Value::Object(Map::new())),
    }
}

fn run_check(args: &[String]) -> Result<(), CliError> {
    let options = parse_options(args, &["policy", "action", "context", "ledger"], &[])?;
    let policy_path = required(&options, "policy")?;
    let action_path = required(&options, "action")?;
    let policy =
        Policy::new(read_json_file(policy_path)?).map_err(|error| CliError::new(error.0))?;
    let action = read_json_file(action_path)?;
    let context = load_context(&options)?;
    let decision = policy
        .decide(&action, Some(&context))
        .map_err(|error| CliError::new(error.0))?;
    if let Some(ledger) = options.get("ledger") {
        append_receipt(ledger, &decision).map_err(|error| CliError::new(error.0))?;
    }
    println!("{}", pretty_json(&decision));
    Ok(())
}

fn run_validate(args: &[String]) -> Result<(), CliError> {
    let options = parse_options(args, &["policy"], &[])?;
    let policy = read_json_file(required(&options, "policy")?)?;
    validate_policy(&policy).map_err(|error| CliError::new(error.0))?;
    let rules = policy
        .get("rules")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let mut object = Map::new();
    object.insert(
        "schema".to_string(),
        Value::String("pca.validation.v1".to_string()),
    );
    object.insert("valid".to_string(), Value::Bool(true));
    object.insert("rules".to_string(), Value::from(rules as u64));
    println!("{}", pretty_json(&Value::Object(object)));
    Ok(())
}

fn run_serve(args: &[String]) -> Result<(), CliError> {
    let options = parse_options(args, &["policy", "ledger"], &[])?;
    let policy = Policy::new(read_json_file(required(&options, "policy")?)?)
        .map_err(|error| CliError::new(error.0))?;
    let ledger = options.get("ledger").map(String::as_str);
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let raw = line.map_err(|error| CliError::new(error.to_string()))?;
        if raw.trim().is_empty() {
            continue;
        }
        let result: Result<Value, String> = (|| {
            let request: Value = serde_json::from_str(&raw).map_err(|error| error.to_string())?;
            validate_request(&request).map_err(|error| error.0)?;
            let context = request
                .get("context")
                .cloned()
                .unwrap_or_else(|| Value::Object(Map::new()));
            let decision = policy
                .decide_validated(&request["action"], &context)
                .map_err(|error| error.0)?;
            if let Some(path) = ledger {
                append_receipt(path, &decision).map_err(|error| error.0)?;
            }
            Ok(decision)
        })();
        match result {
            Ok(decision) => {
                let text = canonical_string(&decision).map_err(|error| CliError::new(error.0))?;
                writeln!(stdout, "{text}").map_err(|error| CliError::new(error.to_string()))?;
            }
            Err(message) => {
                let text = canonical_string(&error_value(&message))
                    .map_err(|error| CliError::new(error.0))?;
                writeln!(stdout, "{text}").map_err(|error| CliError::new(error.to_string()))?;
            }
        }
        stdout
            .flush()
            .map_err(|error| CliError::new(error.to_string()))?;
    }
    Ok(())
}

fn run_verify_ledger(args: &[String]) -> Result<(), CliError> {
    let options = parse_options(args, &["ledger"], &[])?;
    let summary =
        verify_ledger(required(&options, "ledger")?).map_err(|error| CliError::new(error.0))?;
    println!("{}", pretty_json(&summary.to_value()));
    Ok(())
}

fn run_public_key(args: &[String]) -> Result<(), CliError> {
    let options = parse_options(args, &["seed-file"], &[])?;
    let seed = read_seed(required(&options, "seed-file")?)?;
    let public = public_key_from_seed(&seed).map_err(|error| CliError::new(error.0))?;
    let encoded = encode_public_key(&public).map_err(|error| CliError::new(error.0))?;
    let mut object = Map::new();
    object.insert(
        "schema".to_string(),
        Value::String("pca.public_key.v1".to_string()),
    );
    object.insert("public_key".to_string(), Value::String(encoded));
    println!("{}", pretty_json(&Value::Object(object)));
    Ok(())
}

fn run_sign_checkpoint(args: &[String]) -> Result<(), CliError> {
    let options = parse_options(
        args,
        &[
            "ledger",
            "ledger-id",
            "key-id",
            "seed-file",
            "issued-at",
            "seq",
        ],
        &[],
    )?;
    let ledger_path = required(&options, "ledger")?;
    let ledger_id = required(&options, "ledger-id")?;
    let key_id = required(&options, "key-id")?;
    let seed = read_seed(required(&options, "seed-file")?)?;
    let (summary, hashes) =
        verify_ledger_hashes(ledger_path).map_err(|error| CliError::new(error.0))?;
    let seq = match options.get("seq") {
        Some(text) => text
            .parse::<u64>()
            .map_err(|_| CliError::new("seq must be a non-negative integer"))?,
        None => summary.count as u64,
    };
    if seq > summary.count as u64 {
        return Err(CliError::new("seq is outside the ledger"));
    }
    let head = hashes
        .get(seq as usize)
        .ok_or_else(|| CliError::new("seq is outside the ledger"))?;
    let issued_at = options.get("issued-at").cloned().unwrap_or_else(now_utc);
    let body = build_checkpoint_body(ledger_id, seq, None, head, &issued_at)
        .map_err(|error| CliError::new(error.0))?;
    let envelope = sign_checkpoint(&body, key_id, &seed).map_err(|error| CliError::new(error.0))?;
    println!("{}", pretty_json(&envelope));
    Ok(())
}

fn run_verify_checkpoints(args: &[String]) -> Result<(), CliError> {
    let options = parse_options(
        args,
        &["ledger", "ledger-id", "checkpoints", "keys", "previous"],
        &[],
    )?;
    let ledger_path = required(&options, "ledger")?;
    let ledger_id = required(&options, "ledger-id")?;
    let checkpoints = read_envelopes(required(&options, "checkpoints")?)?;
    let keys = read_object_file(required(&options, "keys")?)?;
    let previous = match options.get("previous") {
        Some(path) => Some(read_json_file(path)?),
        None => None,
    };
    let (latest, summary) = verify_checkpoints(
        ledger_path,
        &checkpoints,
        &keys,
        ledger_id,
        previous.as_ref(),
    )
    .map_err(|error| CliError::new(error.0))?;
    let mut object = Map::new();
    object.insert(
        "schema".to_string(),
        Value::String("pca.checkpoint_check.v1".to_string()),
    );
    object.insert("valid".to_string(), Value::Bool(true));
    object.insert("ledger".to_string(), Value::String(ledger_id.to_string()));
    object.insert(
        "ledger_count".to_string(),
        Value::from(summary.count as u64),
    );
    object.insert(
        "ledger_head".to_string(),
        Value::String(summary.head.clone()),
    );
    object.insert("checkpoint".to_string(), latest.unwrap_or(Value::Null));
    println!("{}", pretty_json(&Value::Object(object)));
    Ok(())
}

fn run_sign_approval(args: &[String]) -> Result<(), CliError> {
    let options = parse_options(
        args,
        &[
            "policy",
            "action",
            "context",
            "approval-id",
            "approver-key-id",
            "seed-file",
            "granted-at",
            "expires-at",
        ],
        &["reusable"],
    )?;
    let policy = read_json_file(required(&options, "policy")?)?;
    let action = read_json_file(required(&options, "action")?)?;
    let context = load_context(&options)?;
    let decision =
        decide(&policy, &action, Some(&context)).map_err(|error| CliError::new(error.0))?;
    if decision.get("effect").and_then(Value::as_str) != Some("ask") {
        return Err(CliError::new("decision effect is not ask"));
    }
    let Some(request) = decision.get("approval_request").and_then(Value::as_str) else {
        return Err(CliError::new("decision effect is not ask"));
    };
    let seed = read_seed(required(&options, "seed-file")?)?;
    let approval_id = required(&options, "approval-id")?;
    let approver_key_id = required(&options, "approver-key-id")?;
    let expires_at = required(&options, "expires-at")?;
    let granted_at = options.get("granted-at").cloned().unwrap_or_else(now_utc);
    let single_use = !options.contains_key("reusable");
    let body = build_approval_body(
        request,
        approval_id,
        approver_key_id,
        &granted_at,
        expires_at,
        single_use,
    )
    .map_err(|error| CliError::new(error.0))?;
    let envelope =
        sign_approval(&body, approver_key_id, &seed).map_err(|error| CliError::new(error.0))?;
    println!("{}", pretty_json(&envelope));
    Ok(())
}

fn run_verify_approval(args: &[String]) -> Result<(), CliError> {
    let options = parse_options(
        args,
        &[
            "policy", "action", "context", "envelope", "keys", "now", "skew", "consumed",
        ],
        &[],
    )?;
    let policy = read_json_file(required(&options, "policy")?)?;
    let action = read_json_file(required(&options, "action")?)?;
    let context = load_context(&options)?;
    let envelope = read_json_file(required(&options, "envelope")?)?;
    let keys = read_object_file(required(&options, "keys")?)?;
    let consumed = match options.get("consumed") {
        Some(path) => {
            let value = read_json_file(path)?;
            let array = value
                .as_array()
                .ok_or_else(|| CliError::new("consumed file must be a JSON list of strings"))?;
            let mut set = HashSet::new();
            for item in array {
                let text = item
                    .as_str()
                    .ok_or_else(|| CliError::new("consumed file must be a JSON list of strings"))?;
                set.insert(text.to_string());
            }
            Some(set)
        }
        None => None,
    };
    let now = options.get("now").cloned().unwrap_or_else(now_utc);
    let skew = match options.get("skew") {
        Some(text) => text
            .parse::<f64>()
            .map_err(|_| CliError::new("skew must be a non-negative number"))?,
        None => 0.0,
    };
    if !skew.is_finite() || skew < 0.0 {
        return Err(CliError::new("skew must be a non-negative number"));
    }
    let body = verify_approval_for_decision(
        &envelope,
        &ApprovalCheck {
            policy: &policy,
            action: &action,
            context: Some(&context),
            trusted_keys: &keys,
            now: &now,
            allowed_skew_seconds: skew,
            consumed: consumed.as_ref(),
            authorize: None,
        },
    )
    .map_err(|error| CliError::new(error.0))?;
    let mut object = Map::new();
    object.insert(
        "schema".to_string(),
        Value::String("pca.approval_check.v1".to_string()),
    );
    object.insert("valid".to_string(), Value::Bool(true));
    object.insert("approval_id".to_string(), body["approval_id"].clone());
    object.insert("request".to_string(), body["request"].clone());
    object.insert("single_use".to_string(), body["single_use"].clone());
    println!("{}", pretty_json(&Value::Object(object)));
    Ok(())
}

const USAGE: &str = "Usage: pca <command> [options]\n\nOptions:\n  -h, --help      Show this help.\n  -V, --version   Print the version.\n\nCommands:\n  version\n  check --policy FILE --action FILE [--context FILE] [--ledger FILE]\n  validate --policy FILE\n  serve --policy FILE [--ledger FILE]\n  verify-ledger --ledger FILE\n  public-key --seed-file FILE\n  sign-checkpoint --ledger FILE --ledger-id ID --key-id ID --seed-file FILE [--issued-at TIME] [--seq N]\n  verify-checkpoints --ledger FILE --ledger-id ID --checkpoints FILE --keys FILE [--previous FILE]\n  sign-approval --policy FILE --action FILE [--context FILE] --approval-id ID --approver-key-id ID --seed-file FILE --expires-at TIME [--granted-at TIME] [--reusable]\n  verify-approval --policy FILE --action FILE [--context FILE] --envelope FILE --keys FILE [--now TIME] [--skew SECONDS] [--consumed FILE]\n";

/// Run the CLI and return an exit code.
pub fn run(args: &[String]) -> i32 {
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!("{USAGE}");
        return EXIT_OK;
    }
    let command = args[0].as_str();
    if command == "version" || command == "--version" || command == "-V" {
        println!("{}", env!("CARGO_PKG_VERSION"));
        return EXIT_OK;
    }
    let rest = &args[1..];
    let result = match command {
        "check" => run_check(rest),
        "validate" => run_validate(rest),
        "serve" => run_serve(rest),
        "verify-ledger" => run_verify_ledger(rest),
        "public-key" => run_public_key(rest),
        "sign-checkpoint" => run_sign_checkpoint(rest),
        "verify-checkpoints" => run_verify_checkpoints(rest),
        "sign-approval" => run_sign_approval(rest),
        "verify-approval" => run_verify_approval(rest),
        _ => Err(CliError::new(format!("unknown command '{command}'"))),
    };
    match result {
        Ok(()) => EXIT_OK,
        Err(error) => {
            emit_error(&error.0);
            EXIT_ERROR
        }
    }
}
