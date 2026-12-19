//! Minimal embedding example for a host such as a desktop agent.
//!
//! Run with:
//!   cargo run --example rust_host

use pca::policy::Policy;
use serde_json::{json, Value};

fn example_policy() -> Value {
    json!({
        "schema": "pca.policy.v1",
        "name": "host-example",
        "default": "deny",
        "rules": [
            {
                "id": "allow-workspace-read",
                "match": {
                    "kind": "file.read",
                    "target": { "starts_with": "/workspace/" }
                },
                "effect": "allow",
                "reason": "read inside the workspace"
            },
            {
                "id": "ask-shell",
                "match": { "kind": "shell.exec" },
                "effect": "ask",
                "reason": "shell command needs human approval"
            }
        ]
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy = Policy::new(example_policy())?;

    let action = json!({
        "schema": "pca.action.v1",
        "id": "act-001",
        "kind": "file.read",
        "target": "/workspace/notes.txt"
    });
    let context = json!({
        "environment": "development",
        "actor_role": "desktop-agent"
    });

    let decision = policy.decide(&action, Some(&context))?;
    println!("{}", serde_json::to_string_pretty(&decision)?);

    match decision["effect"].as_str() {
        Some("allow") => println!("host: run the action"),
        Some("ask") => println!(
            "host: request approval for {}",
            decision["approval_request"]
        ),
        _ => println!("host: block the action"),
    }
    Ok(())
}
