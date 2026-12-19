//! Proof-Carrying Actions: a fast, deterministic decision gate for AI agent actions.
//!
//! The crate is split into:
//! - [`canonical`]: strict v1 JSON canonicalization and SHA-256 digests
//! - [`schema`]: strict validators for policies, actions, contexts and requests
//! - [`engine`]: the pure deterministic decision core
//! - [`policy`]: a validated policy wrapper for hot-path hosts
//! - [`ledger`]: append-only hash-chained decision receipts
//! - [`signed`]: host-side Ed25519 checkpoint and approval helpers
//! - [`ffi`]: stable C ABI for non-Rust hosts

pub mod canonical;
pub mod cli;
pub mod engine;
pub mod ffi;
pub mod ledger;
pub mod policy;
pub mod schema;
pub mod signed;

pub use engine::decide;
pub use policy::Policy;
