use pca::canonical::{canonical_bytes, canonical_string, digest, GENESIS_HASH};
use pca::engine::decide;
use pca::ledger::{append_receipt, verify_ledger, verify_ledger_hashes};
use pca::policy::Policy;
use pca::schema::{validate_action, validate_context, validate_policy, validate_request};
use pca::signed::{
    build_approval_body, build_checkpoint_body, decode_base64url, encode_base64url,
    encode_public_key, public_key_from_seed, sign_approval, sign_bytes, sign_checkpoint,
    verify_approval_for_decision, verify_bytes, verify_checkpoints, verify_signed_approval,
    verify_signed_checkpoint, ApprovalCheck,
};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read_json(relative: &str) -> Value {
    let text = fs::read_to_string(root().join(relative)).expect("read fixture");
    serde_json::from_str(&text).expect("parse fixture")
}

fn seed() -> Vec<u8> {
    seed_hex(SEED_HEX)
}

fn seed_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
        .collect()
}

fn temp_dir(label: &str) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let path =
        std::env::temp_dir().join(format!("pca-rs-{label}-{}-{counter}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn keys(pairs: &[(&str, &str)]) -> Map<String, Value> {
    let mut map = Map::new();
    for (key, value) in pairs {
        map.insert((*key).to_string(), Value::String((*value).to_string()));
    }
    map
}

fn example_inputs() -> (Value, Value, Value, Value) {
    (
        read_json("examples/policy.json"),
        read_json("examples/action_allow.json"),
        read_json("examples/action_ask.json"),
        read_json("examples/context_dev.json"),
    )
}

fn example_decision() -> Value {
    let (policy, _, action, context) = example_inputs();
    decide(&policy, &action, Some(&context)).unwrap()
}

#[test]
fn canonical_samples_match_the_spec() {
    let vectors = read_json("spec/conformance/vectors.json");
    for sample in vectors["canonical_json_samples"].as_array().unwrap() {
        let value = &sample["value"];
        assert_eq!(
            canonical_string(value).unwrap(),
            sample["canonical"].as_str().unwrap()
        );
        assert_eq!(digest(value).unwrap(), sample["digest"].as_str().unwrap());
    }
    assert_eq!(
        canonical_string(&json!({"b": 1, "a": [true, null, "x"]})).unwrap(),
        "{\"a\":[true,null,\"x\"],\"b\":1}"
    );
    assert_eq!(
        canonical_string(&json!({"text": "line\nquote\"slash\\tab\t"})).unwrap(),
        "{\"text\":\"line\\nquote\\\"slash\\\\tab\\t\"}"
    );
    assert!(canonical_string(&json!({"x": 1.5})).is_err());
    assert!(canonical_string(&json!([0.0])).is_err());
    assert_eq!(canonical_bytes(&json!(true)).unwrap(), b"true");
    assert_eq!(canonical_bytes(&json!(1)).unwrap(), b"1");
    assert_eq!(
        digest(&json!({"schema": "x", "n": 7})).unwrap(),
        "sha256:6c037f6a4d8363852e00e1cff808f52abd9a8d99d6f61287a5cd801a72ef9e1c"
    );
}

#[test]
fn all_conformance_vectors_pass() {
    let vectors = read_json("spec/conformance/vectors.json");
    let policies = vectors["policies"].as_object().unwrap();
    let cases = vectors["vectors"].as_array().unwrap();
    assert!(cases.len() >= 20);
    let decisions = read_json("spec/conformance/decisions.json");
    let decisions: std::collections::HashMap<String, Value> = decisions["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| {
            (
                case["name"].as_str().unwrap().to_string(),
                case["decision"].clone(),
            )
        })
        .collect();
    for case in cases {
        let policy = policies.get(case["policy"].as_str().unwrap()).unwrap();
        let action = &case["action"];
        let context = case.get("context").cloned().unwrap_or_else(|| json!({}));
        let decision = decide(policy, action, Some(&context)).unwrap();
        let expected = &case["expect"];
        assert_eq!(decision["effect"], expected["effect"], "{}", case["name"]);
        assert_eq!(decision["rule"], expected["rule"], "{}", case["name"]);
        assert_eq!(
            decision["matched_rules"], expected["matched_rules"],
            "{}",
            case["name"]
        );
        if expected["effect"] == "ask" {
            assert!(decision["approval_request"]
                .as_str()
                .unwrap()
                .starts_with("sha256:"));
        } else {
            assert!(decision["approval_request"].is_null());
        }
        assert_eq!(
            &decision,
            decisions.get(case["name"].as_str().unwrap()).unwrap(),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn examples_and_rule_order_semantics() {
    let (policy, allow, ask, dev) = example_inputs();
    let allowed = decide(&policy, &allow, Some(&dev)).unwrap();
    assert_eq!(allowed["effect"], "allow");
    assert_eq!(allowed["rule"], "allow-workspace-write");
    assert_eq!(allowed["matched_rules"], json!(["allow-workspace-write"]));
    assert!(allowed["approval_request"].is_null());

    let asked = decide(&policy, &ask, Some(&dev)).unwrap();
    assert_eq!(asked["effect"], "ask");
    assert_eq!(asked["rule"], "ask-shell");
    assert_eq!(asked["approval_request"].as_str().unwrap().len(), 71);

    let deny_action = read_json("examples/action_deny.json");
    let denied = decide(&policy, &deny_action, Some(&dev)).unwrap();
    assert_eq!(denied["effect"], "deny");
    assert_eq!(denied["rule"], "deny-destructive-shell");
    assert_eq!(
        denied["matched_rules"],
        json!(["ask-shell", "deny-destructive-shell"])
    );
    assert!(denied["approval_request"].is_null());

    let mut reversed = policy.clone();
    let rules = reversed["rules"].as_array_mut().unwrap();
    rules.reverse();
    let reordered = decide(&reversed, &deny_action, Some(&dev)).unwrap();
    for key in [
        "effect",
        "reason",
        "rule",
        "matched_rules",
        "action",
        "context",
    ] {
        assert_eq!(denied[key], reordered[key]);
    }
    assert_ne!(denied["policy"], reordered["policy"]);

    let production = json!({"environment": "production"});
    let prod = decide(&policy, &ask, Some(&production)).unwrap();
    assert_eq!(prod["effect"], "deny");
    assert_eq!(prod["rule"], "deny-production-shell");

    let no_context = decide(&policy, &allow, None).unwrap();
    assert_eq!(no_context["effect"], "allow");
    assert_ne!(no_context["context"], allowed["context"]);
}

#[test]
fn precedence_and_default_behavior() {
    let policy = json!({
        "schema": "pca.policy.v1",
        "default": "allow",
        "rules": [
            {"id": "z-allow", "match": {"kind": "x"}, "effect": "allow", "reason": "allow"},
            {"id": "a-ask", "match": {"kind": "x"}, "effect": "ask", "reason": "ask"},
            {"id": "m-deny", "match": {"kind": "x"}, "effect": "deny", "reason": "deny"}
        ]
    });
    let action = json!({"schema": "pca.action.v1", "kind": "x"});
    let decision = decide(&policy, &action, None).unwrap();
    assert_eq!(decision["effect"], "deny");
    assert_eq!(decision["rule"], "m-deny");
    assert_eq!(
        decision["matched_rules"],
        json!(["a-ask", "m-deny", "z-allow"])
    );

    let empty = json!({"schema": "pca.policy.v1", "default": "ask", "rules": []});
    let defaulted = decide(&empty, &action, None).unwrap();
    assert_eq!(defaulted["effect"], "ask");
    assert!(defaulted["rule"].is_null());
    assert_eq!(
        defaulted["reason"],
        "no rule matched; default effect applied"
    );
    assert!(defaulted["approval_request"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    assert_eq!(defaulted["policy"]["name"], "unnamed");
}

#[test]
fn schema_validation_rejects_invalid_inputs() {
    let valid_policy = json!({
        "schema": "pca.policy.v1",
        "default": "deny",
        "rules": [{"id": "r1", "match": {"kind": "test"}, "effect": "allow", "reason": "test rule"}]
    });
    validate_policy(&valid_policy).unwrap();

    let mut extra = valid_policy.clone();
    extra["extra"] = json!(1);
    assert!(validate_policy(&extra)
        .unwrap_err()
        .0
        .contains("unknown field"));

    let mut duplicate = valid_policy.clone();
    let rule = duplicate["rules"][0].clone();
    duplicate["rules"].as_array_mut().unwrap().push(rule);
    assert!(validate_policy(&duplicate)
        .unwrap_err()
        .0
        .contains("duplicate rule id"));

    let mut bad_effect = valid_policy.clone();
    bad_effect["rules"][0]["effect"] = json!("permit");
    assert!(validate_policy(&bad_effect).is_err());

    let mut bad_operator = valid_policy.clone();
    bad_operator["rules"][0]["match"]["attributes.x"] = json!({"regex": ".*"});
    assert!(validate_policy(&bad_operator)
        .unwrap_err()
        .0
        .contains("unknown operator"));

    let mut empty_condition = valid_policy.clone();
    empty_condition["rules"][0]["match"]["attributes.x"] = json!({});
    assert!(validate_policy(&empty_condition).is_err());

    let mut bool_number = valid_policy.clone();
    bool_number["rules"][0]["match"]["attributes.x"] = json!({"gt": true});
    assert!(validate_policy(&bool_number).is_err());

    let mut newline_id = valid_policy.clone();
    newline_id["rules"][0]["id"] = json!("rule\n");
    assert!(validate_policy(&newline_id).is_err());
    let mut newline_field = valid_policy.clone();
    newline_field["rules"][0]["match"] = json!({"kind\n": {"eq": "x"}});
    assert!(validate_policy(&newline_field).is_err());

    assert!(validate_action(&json!({"schema": "pca.action.v1"}))
        .unwrap_err()
        .0
        .contains("missing required field 'kind'"));
    assert!(
        validate_action(&json!({"schema": "pca.action.v1", "kind": "x", "os": "linux"}))
            .unwrap_err()
            .0
            .contains("unknown field")
    );
    assert!(validate_context(&json!([])).is_err());
    assert!(validate_request(&json!({
        "schema": "pca.request.v1",
        "action": {"schema": "pca.action.v1", "kind": "test"}
    }))
    .is_ok());
    assert!(validate_request(&json!({
        "schema": "pca.request.v0",
        "action": {"schema": "pca.action.v1", "kind": "test"}
    }))
    .is_err());
}

#[test]
fn ledger_chain_and_tamper_detection() {
    let dir = temp_dir("ledger");
    let path = dir.join("ledger.jsonl");
    fs::write(&path, "").unwrap();
    let summary = verify_ledger(&path).unwrap();
    assert!(summary.valid);
    assert_eq!(summary.count, 0);
    assert_eq!(summary.head, GENESIS_HASH);

    let decision = example_decision();
    append_receipt(&path, &decision).unwrap();
    let raw = fs::read(&path).unwrap();
    fs::write(&path, &raw[..raw.len() - 1]).unwrap();
    let repaired = append_receipt(&path, &decision).unwrap();
    assert_eq!(repaired["seq"], 2);
    assert_eq!(verify_ledger(&path).unwrap().count, 2);
    fs::write(&path, "").unwrap();
    let first = append_receipt(&path, &decision).unwrap();
    let second = append_receipt(&path, &decision).unwrap();
    assert_eq!(first["seq"], 1);
    assert_eq!(second["seq"], 2);
    assert_eq!(second["prev"], first["hash"]);
    let (summary, hashes) = verify_ledger_hashes(&path).unwrap();
    assert_eq!(summary.count, 2);
    assert_eq!(summary.head, second["hash"]);
    assert_eq!(hashes.len(), 3);

    let text = fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let mut tampered: Value = serde_json::from_str(lines[0]).unwrap();
    tampered["decision"]["effect"] = json!("deny");
    let tampered_line = canonical_string(&tampered).unwrap();
    fs::write(&path, format!("{tampered_line}\n{}\n", lines[1])).unwrap();
    assert!(verify_ledger(&path)
        .unwrap_err()
        .0
        .contains("hash does not match"));

    fs::write(&path, "not json\n").unwrap();
    assert!(append_receipt(&path, &decision).is_err());
    assert!(verify_ledger(dir.join("missing.jsonl"))
        .unwrap_err()
        .0
        .contains("not found"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn ed25519_signatures_match_rfc8032() {
    let vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];
    for (seed_text, public_text, message_text, sig_text) in vectors {
        let seed = seed_hex(seed_text);
        let public = seed_hex(public_text);
        let message = seed_hex(message_text);
        let signature = seed_hex(sig_text);
        assert_eq!(
            public_key_from_seed(&seed).unwrap().as_slice(),
            public.as_slice()
        );
        assert_eq!(
            sign_bytes(&seed, &message).unwrap().as_slice(),
            signature.as_slice()
        );
        assert!(verify_bytes(&public, &message, &signature));
        assert!(!verify_bytes(&public, b"different", &signature));
    }
    assert!(!verify_bytes(&[0u8; 31], b"m", &[0u8; 64]));
    assert!(!verify_bytes(&[0u8; 32], b"m", &[0u8; 63]));
    assert!(public_key_from_seed(&[0u8; 31]).is_err());
    assert!(sign_bytes(&[0u8; 31], b"m").is_err());
}

#[test]
fn signed_conformance_vectors_and_envelopes() {
    let vectors = read_json("spec/conformance/signed-vectors.json");
    let seed = seed_hex(vectors["seed_hex"].as_str().unwrap());
    let public = encode_public_key(&public_key_from_seed(&seed).unwrap()).unwrap();
    assert_eq!(public, vectors["public_key"].as_str().unwrap());
    let key_map = keys(&[
        ("ledger-key-2026-01", &public),
        ("approver-key-ops-1", &public),
    ]);
    for (name, domain, schema) in [
        (
            "checkpoint",
            "pca.signed_checkpoint.v1\n",
            "pca.signed_checkpoint.v1",
        ),
        (
            "approval",
            "pca.signed_approval.v1\n",
            "pca.signed_approval.v1",
        ),
    ] {
        let vector = &vectors[name];
        let envelope = &vector["envelope"];
        let body = &envelope["body"];
        let expected_input = format!("{}{}", domain, canonical_string(body).unwrap());
        assert_eq!(
            expected_input,
            vector["canonical_signature_input"].as_str().unwrap()
        );
        let signature = sign_bytes(&seed, expected_input.as_bytes()).unwrap();
        assert_eq!(
            encode_base64url(&signature),
            envelope["sig"].as_str().unwrap()
        );
        assert_eq!(envelope["schema"].as_str().unwrap(), schema);
        if name == "checkpoint" {
            let verified = verify_signed_checkpoint(envelope, &key_map).unwrap();
            assert_eq!(verified["seq"], 42);
        } else {
            let verified =
                verify_signed_approval(envelope, &key_map, "2026-12-19T09:10:00Z", 0.0).unwrap();
            assert_eq!(verified["approval_id"], "apr-0001");
        }
    }
    assert!(decode_base64url("base64url:AAAA=", "sig").is_err());
    assert!(decode_base64url("base64url:not valid!", "sig").is_err());
}

#[test]
fn signed_checkpoint_ledger_pinning_and_tamper() {
    let dir = temp_dir("signed");
    let ledger = dir.join("ledger.jsonl");
    let decision = example_decision();
    let first = append_receipt(&ledger, &decision).unwrap();
    let second = append_receipt(&ledger, &decision).unwrap();
    let seed = seed();
    let public = encode_public_key(&public_key_from_seed(&seed).unwrap()).unwrap();
    let key_map = keys(&[("ledger-key", &public)]);

    let one = sign_checkpoint(
        &build_checkpoint_body(
            "ledger-a",
            1,
            None,
            first["hash"].as_str().unwrap(),
            "2026-12-19T10:00:00Z",
        )
        .unwrap(),
        "ledger-key",
        &seed,
    )
    .unwrap();
    let two = sign_checkpoint(
        &build_checkpoint_body(
            "ledger-a",
            2,
            None,
            second["hash"].as_str().unwrap(),
            "2026-12-19T10:01:00Z",
        )
        .unwrap(),
        "ledger-key",
        &seed,
    )
    .unwrap();
    let (latest, summary) = verify_checkpoints(
        &ledger,
        &[one.clone(), two.clone()],
        &key_map,
        "ledger-a",
        None,
    )
    .unwrap();
    assert_eq!(latest.unwrap()["seq"], 2);
    assert_eq!(summary.count, 2);

    let other = Map::new();
    assert!(verify_signed_checkpoint(&one, &other)
        .unwrap_err()
        .0
        .contains("unknown key_id"));
    let wrong_ledger = verify_checkpoints(
        &ledger,
        std::slice::from_ref(&one),
        &key_map,
        "ledger-b",
        None,
    );
    assert!(wrong_ledger
        .unwrap_err()
        .0
        .contains("ledger does not match"));

    let wrong_head =
        build_checkpoint_body("ledger-a", 1, None, GENESIS_HASH, "2026-12-19T10:00:00Z").unwrap();
    let wrong_head = sign_checkpoint(&wrong_head, "ledger-key", &seed).unwrap();
    assert!(
        verify_checkpoints(&ledger, &[wrong_head], &key_map, "ledger-a", None)
            .unwrap_err()
            .0
            .contains("head does not match ledger")
    );

    let previous_ahead = json!({"seq": 3, "head": second["hash"]});
    assert!(verify_checkpoints(
        &ledger,
        std::slice::from_ref(&one),
        &key_map,
        "ledger-a",
        Some(&previous_ahead)
    )
    .unwrap_err()
    .0
    .contains("shorter than the previous"));
    let previous_two = json!({"seq": 2, "head": second["hash"]});
    assert!(verify_checkpoints(
        &ledger,
        std::slice::from_ref(&one),
        &key_map,
        "ledger-a",
        Some(&previous_two)
    )
    .unwrap_err()
    .0
    .contains("older than pinned"));
    let previous_wrong = json!({"seq": 2, "head": first["hash"]});
    assert!(verify_checkpoints(
        &ledger,
        std::slice::from_ref(&two),
        &key_map,
        "ledger-a",
        Some(&previous_wrong)
    )
    .unwrap_err()
    .0
    .contains("conflicts with pinned"));
    assert!(verify_checkpoints(
        &ledger,
        &[two.clone(), one.clone()],
        &key_map,
        "ledger-a",
        None
    )
    .unwrap_err()
    .0
    .contains("must increase"));

    let modified = json!({
        "schema": one["schema"],
        "body": {
            "schema": "pca.checkpoint.v1",
            "ledger": "ledger-b",
            "seq": 1,
            "count": 1,
            "head": first["hash"],
            "issued_at": "2026-12-19T10:00:00Z"
        },
        "alg": one["alg"],
        "key_id": one["key_id"],
        "sig": one["sig"]
    });
    assert!(verify_signed_checkpoint(&modified, &key_map)
        .unwrap_err()
        .0
        .contains("does not verify"));

    // Empty ledger with a checkpoint at seq 0.
    let empty_ledger = dir.join("empty.jsonl");
    fs::write(&empty_ledger, "").unwrap();
    let zero = sign_checkpoint(
        &build_checkpoint_body("ledger-a", 0, None, GENESIS_HASH, "2026-12-19T10:00:00Z").unwrap(),
        "ledger-key",
        &seed,
    )
    .unwrap();
    let (latest, summary) =
        verify_checkpoints(&empty_ledger, &[zero], &key_map, "ledger-a", None).unwrap();
    assert_eq!(latest.unwrap()["seq"], 0);
    assert_eq!(summary.count, 0);

    // Truncation is detected when pinned state has a newer checkpoint.
    let text = fs::read_to_string(&ledger).unwrap();
    fs::write(&ledger, format!("{}\n", text.lines().next().unwrap())).unwrap();
    assert!(verify_checkpoints(
        &ledger,
        &[two],
        &key_map,
        "ledger-a",
        Some(&json!({"seq": 2, "head": second["hash"]}))
    )
    .unwrap_err()
    .0
    .contains("shorter than the previous"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn signed_approval_binding_time_and_single_use() {
    let (policy, _, action, context) = example_inputs();
    let decision = decide(&policy, &action, Some(&context)).unwrap();
    let request = decision["approval_request"].as_str().unwrap();
    let seed = seed();
    let public = encode_public_key(&public_key_from_seed(&seed).unwrap()).unwrap();
    let key_map = keys(&[
        ("approver-key-ops-1", &public),
        (
            "ledger-key",
            &encode_public_key(
                &public_key_from_seed(&seed_hex(
                    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                ))
                .unwrap(),
            )
            .unwrap(),
        ),
    ]);
    let body = build_approval_body(
        request,
        "apr-0001",
        "approver-key-ops-1",
        "2026-12-19T09:55:00Z",
        "2026-12-19T10:15:00Z",
        true,
    )
    .unwrap();
    let envelope = sign_approval(&body, "approver-key-ops-1", &seed).unwrap();
    let now = "2026-12-19T10:00:00Z";
    let verified = verify_signed_approval(&envelope, &key_map, now, 0.0).unwrap();
    assert_eq!(verified["request"], request);
    let checked = verify_approval_for_decision(
        &envelope,
        &ApprovalCheck {
            policy: &policy,
            action: &action,
            context: Some(&context),
            trusted_keys: &key_map,
            now,
            allowed_skew_seconds: 0.0,
            consumed: None,
            authorize: None,
        },
    )
    .unwrap();
    assert_eq!(checked["approval_id"], "apr-0001");

    let consumed: HashSet<String> = ["apr-0001".to_string()].into_iter().collect();
    let replay = verify_approval_for_decision(
        &envelope,
        &ApprovalCheck {
            policy: &policy,
            action: &action,
            context: Some(&context),
            trusted_keys: &key_map,
            now,
            allowed_skew_seconds: 0.0,
            consumed: Some(&consumed),
            authorize: None,
        },
    );
    assert!(replay.unwrap_err().0.contains("already consumed"));

    let reusable = sign_approval(
        &build_approval_body(
            request,
            "apr-0001",
            "approver-key-ops-1",
            "2026-12-19T09:55:00Z",
            "2026-12-19T10:15:00Z",
            false,
        )
        .unwrap(),
        "approver-key-ops-1",
        &seed,
    )
    .unwrap();
    assert!(verify_approval_for_decision(
        &reusable,
        &ApprovalCheck {
            policy: &policy,
            action: &action,
            context: Some(&context),
            trusted_keys: &key_map,
            now,
            allowed_skew_seconds: 0.0,
            consumed: Some(&consumed),
            authorize: None,
        },
    )
    .is_ok());

    assert!(
        verify_signed_approval(&envelope, &key_map, "2026-12-19T10:15:00Z", 0.0)
            .unwrap_err()
            .0
            .contains("expired")
    );
    for skew in [f64::NAN, f64::INFINITY, -1.0, 86_401.0] {
        assert!(verify_signed_approval(&envelope, &key_map, now, skew)
            .unwrap_err()
            .0
            .contains("allowed_skew_seconds"));
    }

    let future = sign_approval(
        &build_approval_body(
            request,
            "apr-0002",
            "approver-key-ops-1",
            "2026-12-19T10:00:05Z",
            "2026-12-19T10:15:05Z",
            true,
        )
        .unwrap(),
        "approver-key-ops-1",
        &seed,
    )
    .unwrap();
    assert!(verify_signed_approval(&future, &key_map, now, 0.0)
        .unwrap_err()
        .0
        .contains("future"));
    assert!(verify_signed_approval(&future, &key_map, now, 10.0).is_ok());

    assert!(build_approval_body(
        request,
        "apr-0002",
        "approver-key-ops-1",
        "2026-12-19T10:00:00Z",
        "2026-12-19T09:00:00Z",
        true,
    )
    .is_err());

    let wrong_key = sign_approval(&body, "ledger-key", &seed);
    assert!(wrong_key.unwrap_err().0.contains("approver_key_id"));

    let mut wrong_key_id = envelope.clone();
    wrong_key_id["key_id"] = json!("ledger-key");
    assert!(verify_signed_approval(&wrong_key_id, &key_map, now, 0.0)
        .unwrap_err()
        .0
        .contains("key_id must equal"));

    let modified_action = json!({
        "schema": "pca.action.v1",
        "id": "example-ask",
        "kind": "shell.exec",
        "target": "different-target",
        "attributes": {"command": "git status"}
    });
    assert!(verify_approval_for_decision(
        &envelope,
        &ApprovalCheck {
            policy: &policy,
            action: &modified_action,
            context: Some(&context),
            trusted_keys: &key_map,
            now,
            allowed_skew_seconds: 0.0,
            consumed: None,
            authorize: None,
        },
    )
    .unwrap_err()
    .0
    .contains("does not match decision"));

    let allow_policy = json!({"schema": "pca.policy.v1", "default": "allow", "rules": []});
    assert!(verify_approval_for_decision(
        &envelope,
        &ApprovalCheck {
            policy: &allow_policy,
            action: &action,
            context: Some(&context),
            trusted_keys: &key_map,
            now,
            allowed_skew_seconds: 0.0,
            consumed: None,
            authorize: None,
        },
    )
    .unwrap_err()
    .0
    .contains("not ask"));

    let authorize = |_: &Value, _: &Value| false;
    assert!(verify_approval_for_decision(
        &envelope,
        &ApprovalCheck {
            policy: &policy,
            action: &action,
            context: Some(&context),
            trusted_keys: &key_map,
            now,
            allowed_skew_seconds: 0.0,
            consumed: None,
            authorize: Some(&authorize),
        },
    )
    .unwrap_err()
    .0
    .contains("not authorized"));
}

#[test]
fn base64url_round_trip_and_canonicality() {
    for length in 1..80usize {
        let data: Vec<u8> = (0..length).map(|index| (index * 37 % 256) as u8).collect();
        let encoded = encode_base64url(&data);
        assert!(encoded.starts_with("base64url:"));
        assert_eq!(decode_base64url(&encoded, "value").unwrap(), data);
    }
    assert!(decode_base64url("base64url:", "value").is_err());
    assert!(decode_base64url("base64url:A", "value").is_err());
    assert!(decode_base64url("base64url:AB", "value").is_err());
    assert!(decode_base64url("base64url:AA", "value").is_ok());
    assert!(decode_base64url("base64url:AB=", "value").is_err());
    assert!(decode_base64url("base64url:AA", "value").unwrap() == vec![0]);
}

#[test]
fn cli_end_to_end() {
    let binary = env!("CARGO_BIN_EXE_pca");
    let policy = root().join("examples/policy.json");
    let action_allow = root().join("examples/action_allow.json");
    let action_ask = root().join("examples/action_ask.json");
    let context_dev = root().join("examples/context_dev.json");
    let dir = temp_dir("cli");
    let ledger = dir.join("ledger.jsonl");

    let output = Command::new(binary).args(["version"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "1.2.0");

    let output = Command::new(binary)
        .args([
            "check",
            "--policy",
            policy.to_str().unwrap(),
            "--action",
            action_allow.to_str().unwrap(),
            "--ledger",
            ledger.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let decision: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(decision["effect"], "allow");

    let requests = fs::read_to_string(root().join("examples/requests.jsonl")).unwrap();
    let mut child = Command::new(binary)
        .args([
            "serve",
            "--policy",
            policy.to_str().unwrap(),
            "--ledger",
            ledger.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(requests.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let effects: Vec<&str> = lines
        .iter()
        .map(|line| line["effect"].as_str().unwrap())
        .collect();
    assert_eq!(effects, vec!["allow", "ask", "deny"]);

    let output = Command::new(binary)
        .args(["verify-ledger", "--ledger", ledger.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["count"], 4);
    assert_eq!(summary["valid"], true);

    // serve continues after a bad line
    let valid_request = r#"{"schema":"pca.request.v1","action":{"schema":"pca.action.v1","kind":"file.write","target":"/workspace/a"}}"#;
    let mut child = Command::new(binary)
        .args(["serve", "--policy", policy.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("not json\n\n{valid_request}\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let lines: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["schema"], "pca.error.v1");
    assert_eq!(lines[1]["effect"], "allow");

    // signed CLI flow
    let seed_file = dir.join("seed.txt");
    fs::write(&seed_file, format!("{SEED_HEX}\n")).unwrap();
    let output = Command::new(binary)
        .args(["public-key", "--seed-file", seed_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let public = serde_json::from_slice::<Value>(&output.stdout).unwrap();
    let public_key = public["public_key"].as_str().unwrap().to_string();
    let keys_file = dir.join("keys.json");
    fs::write(
        &keys_file,
        serde_json::to_string(&json!({"ledger-key": public_key, "approver-key": public_key}))
            .unwrap(),
    )
    .unwrap();

    let output = Command::new(binary)
        .args([
            "sign-checkpoint",
            "--ledger",
            ledger.to_str().unwrap(),
            "--ledger-id",
            "ledger-test",
            "--key-id",
            "ledger-key",
            "--seed-file",
            seed_file.to_str().unwrap(),
            "--issued-at",
            "2026-12-19T10:00:00Z",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let checkpoint_envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(checkpoint_envelope["schema"], "pca.signed_checkpoint.v1");
    let checkpoints_file = dir.join("checkpoints.json");
    fs::write(
        &checkpoints_file,
        serde_json::to_string(&json!([checkpoint_envelope])).unwrap(),
    )
    .unwrap();
    let output = Command::new(binary)
        .args([
            "verify-checkpoints",
            "--ledger",
            ledger.to_str().unwrap(),
            "--ledger-id",
            "ledger-test",
            "--checkpoints",
            checkpoints_file.to_str().unwrap(),
            "--keys",
            keys_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let checked: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(checked["valid"], true);
    assert_eq!(checked["checkpoint"]["seq"], 4);

    let output = Command::new(binary)
        .args([
            "sign-approval",
            "--policy",
            policy.to_str().unwrap(),
            "--action",
            action_ask.to_str().unwrap(),
            "--context",
            context_dev.to_str().unwrap(),
            "--approval-id",
            "apr-0001",
            "--approver-key-id",
            "approver-key",
            "--seed-file",
            seed_file.to_str().unwrap(),
            "--granted-at",
            "2026-12-19T09:55:00Z",
            "--expires-at",
            "2026-12-19T10:15:00Z",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let approval_file = dir.join("approval.json");
    fs::write(&approval_file, &output.stdout).unwrap();
    let base_args = [
        "verify-approval",
        "--policy",
        policy.to_str().unwrap(),
        "--action",
        action_ask.to_str().unwrap(),
        "--context",
        context_dev.to_str().unwrap(),
        "--envelope",
        approval_file.to_str().unwrap(),
        "--keys",
        keys_file.to_str().unwrap(),
    ];
    let output = Command::new(binary)
        .args(base_args)
        .args(["--now", "2026-12-19T10:00:00Z"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let approval_check: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(approval_check["valid"], true);
    assert_eq!(approval_check["approval_id"], "apr-0001");

    let consumed = dir.join("consumed.json");
    fs::write(&consumed, r#"["apr-0001"]"#).unwrap();
    let output = Command::new(binary)
        .args(base_args)
        .args([
            "--now",
            "2026-12-19T10:00:00Z",
            "--consumed",
            consumed.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert!(error["error"]
        .as_str()
        .unwrap()
        .contains("already consumed"));

    let bad = dir.join("bad-action.json");
    fs::write(&bad, r#"{"schema":"pca.action.v1"}"#).unwrap();
    let output = Command::new(binary)
        .args([
            "check",
            "--policy",
            policy.to_str().unwrap(),
            "--action",
            bad.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["schema"], "pca.error.v1");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reusable_policy_matches_one_shot_decide_and_rejects_bad_policy() {
    let dir = temp_dir("policy");
    let policy_value = read_json("examples/policy.json");
    let action = read_json("examples/action_deny.json");
    let context = read_json("examples/context_dev.json");
    let policy = Policy::new(policy_value.clone()).unwrap();
    assert_eq!(policy.as_value(), &policy_value);
    let one_shot = decide(&policy_value, &action, Some(&context)).unwrap();
    let reused = policy.decide(&action, Some(&context)).unwrap();
    assert_eq!(reused, one_shot);
    assert_eq!(policy.clone().into_value(), policy_value);

    let empty_policy = json!({"schema": "pca.policy.v1", "default": "allow", "rules": []});
    let defaulted = Policy::new(empty_policy)
        .unwrap()
        .decide(&action, None)
        .unwrap();
    assert_eq!(defaulted["effect"], "allow");

    let invalid = json!({"schema": "pca.policy.v0", "default": "allow", "rules": []});
    assert!(Policy::new(invalid).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn version_flags_print_package_version() {
    for arg in ["version", "--version", "-V"] {
        let output = Command::new(env!("CARGO_BIN_EXE_pca"))
            .arg(arg)
            .output()
            .expect("run pca");
        assert!(output.status.success(), "{arg}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim(),
            env!("CARGO_PKG_VERSION")
        );
    }
}
