//! Stable C ABI for embedding Proof-Carrying Actions in non-Rust hosts.
//!
//! The host loads the shared library, creates one opaque policy handle with
//! [`pca_policy_new`], and calls [`pca_policy_decide`] for each action. All
//! returned strings and handles must be released with [`pca_string_free`] and
//! [`pca_policy_free`].
//!
//! Errors are returned as status code `1`. Call [`pca_last_error`] on the same
//! thread to read a human-readable message. The returned pointer is valid until
//! the next PCA call on that thread.

use crate::canonical::canonical_string;
use crate::policy::Policy;
use serde_json::Value;
use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;

const OK: i32 = 0;
const ERROR: i32 = 1;

/// Opaque validated policy handle owned by the host.
pub struct PcaPolicy {
    inner: Policy,
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::new("").expect("empty CString"));
}

static VERSION: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

fn clear_error() {
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = CString::new("").expect("empty CString");
    });
}

fn set_error(message: &str) {
    let clean = message.replace('\0', " ");
    LAST_ERROR.with(|cell| {
        *cell.borrow_mut() = CString::new(clean)
            .unwrap_or_else(|_| CString::new("unknown error").expect("static CString"));
    });
}

unsafe fn read_str<'a>(value: *const c_char, name: &str) -> Result<&'a str, String> {
    if value.is_null() {
        return Err(format!("{name} is null"));
    }
    CStr::from_ptr(value)
        .to_str()
        .map_err(|_| format!("{name} is not valid UTF-8"))
}

fn parse_json(text: &str, name: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|error| format!("invalid {name} JSON: {error}"))
}

/// Return the library version as a static NUL-terminated string.
///
/// The pointer is valid for the lifetime of the loaded library. The caller must
/// not free it.
#[no_mangle]
pub extern "C" fn pca_version() -> *const c_char {
    VERSION.as_ptr().cast()
}

/// Return the last error message for the calling thread.
///
/// The pointer is valid until the next PCA call on the same thread. It points
/// to an empty string when no error is set. The caller must not free it.
#[no_mangle]
pub extern "C" fn pca_last_error() -> *const c_char {
    LAST_ERROR.with(|cell| cell.borrow().as_ptr())
}

/// Validate a policy JSON string and create a reusable handle.
///
/// On success, writes the new handle to `out_policy` and returns `0`.
/// On failure, writes null to `out_policy`, keeps the error for
/// [`pca_last_error`], and returns `1`.
#[no_mangle]
pub unsafe extern "C" fn pca_policy_new(
    policy_json: *const c_char,
    out_policy: *mut *mut PcaPolicy,
) -> i32 {
    clear_error();
    if out_policy.is_null() {
        set_error("out_policy is null");
        return ERROR;
    }
    *out_policy = ptr::null_mut();
    let result = (|| -> Result<*mut PcaPolicy, String> {
        let text = read_str(policy_json, "policy_json")?;
        let value = parse_json(text, "policy")?;
        let inner = Policy::new(value).map_err(|error| format!("invalid policy: {error}"))?;
        Ok(Box::into_raw(Box::new(PcaPolicy { inner })))
    })();
    match result {
        Ok(handle) => {
            *out_policy = handle;
            OK
        }
        Err(message) => {
            set_error(&message);
            ERROR
        }
    }
}

/// Validate an action and optional context, then return a decision JSON string.
///
/// `context_json` may be null to use an empty context object. On success,
/// writes a newly allocated NUL-terminated compact JSON string to
/// `out_decision_json` and returns `0`. Release it with [`pca_string_free`].
/// On failure, writes null to `out_decision_json`, keeps the error for
/// [`pca_last_error`], and returns `1`.
#[no_mangle]
pub unsafe extern "C" fn pca_policy_decide(
    policy: *const PcaPolicy,
    action_json: *const c_char,
    context_json: *const c_char,
    out_decision_json: *mut *mut c_char,
) -> i32 {
    clear_error();
    if out_decision_json.is_null() {
        set_error("out_decision_json is null");
        return ERROR;
    }
    *out_decision_json = ptr::null_mut();
    let result = (|| -> Result<*mut c_char, String> {
        if policy.is_null() {
            return Err("policy is null".to_string());
        }
        let policy = &*policy;
        let action_text = read_str(action_json, "action_json")?;
        let action = parse_json(action_text, "action")?;
        let context = if context_json.is_null() {
            None
        } else {
            let context_text = read_str(context_json, "context_json")?;
            Some(parse_json(context_text, "context")?)
        };
        let decision = policy
            .inner
            .decide(&action, context.as_ref())
            .map_err(|error| error.to_string())?;
        let json = canonical_string(&decision).map_err(|error| error.to_string())?;
        let output =
            CString::new(json).map_err(|_| "decision JSON contains a NUL byte".to_string())?;
        Ok(output.into_raw())
    })();
    match result {
        Ok(output) => {
            *out_decision_json = output;
            OK
        }
        Err(message) => {
            set_error(&message);
            ERROR
        }
    }
}

/// Free a policy handle created by [`pca_policy_new`]. A null handle is ignored.
#[no_mangle]
pub unsafe extern "C" fn pca_policy_free(policy: *mut PcaPolicy) {
    if !policy.is_null() {
        drop(Box::from_raw(policy));
    }
}

/// Free a string returned by [`pca_policy_decide`]. A null pointer is ignored.
#[no_mangle]
pub unsafe extern "C" fn pca_string_free(text: *mut c_char) {
    if !text.is_null() {
        drop(CString::from_raw(text));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(text: &str) -> CString {
        CString::new(text).unwrap()
    }

    unsafe fn take_string(pointer: *mut c_char) -> String {
        let text = CStr::from_ptr(pointer).to_string_lossy().into_owned();
        pca_string_free(pointer);
        text
    }

    unsafe fn last_error() -> String {
        CStr::from_ptr(pca_last_error())
            .to_string_lossy()
            .into_owned()
    }

    fn example(relative: &str) -> String {
        std::fs::read_to_string(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative))
            .unwrap()
    }

    #[test]
    fn decides_allow_ask_and_deny_and_reuses_policy() {
        unsafe {
            assert_eq!(
                CStr::from_ptr(pca_version()).to_str().unwrap(),
                env!("CARGO_PKG_VERSION")
            );
            let policy_json = c(&example("examples/policy.json"));
            let mut policy = ptr::null_mut();
            assert_eq!(pca_policy_new(policy_json.as_ptr(), &mut policy), OK);
            assert!(!policy.is_null());

            let context_json = c(&example("examples/context_dev.json"));
            for (action_file, effect) in [
                ("examples/action_allow.json", "allow"),
                ("examples/action_ask.json", "ask"),
                ("examples/action_deny.json", "deny"),
            ] {
                let action_json = c(&example(action_file));
                let mut out = ptr::null_mut();
                assert_eq!(
                    pca_policy_decide(
                        policy,
                        action_json.as_ptr(),
                        context_json.as_ptr(),
                        &mut out
                    ),
                    OK
                );
                let decision = take_string(out);
                let value: Value = serde_json::from_str(&decision).unwrap();
                assert_eq!(value["effect"], effect);
                assert_eq!(value["schema"], "pca.decision.v1");
            }

            let action_json = c(&example("examples/action_allow.json"));
            let mut out = ptr::null_mut();
            assert_eq!(
                pca_policy_decide(policy, action_json.as_ptr(), ptr::null(), &mut out),
                OK
            );
            let value: Value = serde_json::from_str(&take_string(out)).unwrap();
            assert_eq!(value["effect"], "allow");

            pca_policy_free(policy);
            pca_policy_free(ptr::null_mut());
            pca_string_free(ptr::null_mut());
        }
    }

    #[test]
    fn rejects_bad_inputs_and_sets_errors() {
        unsafe {
            let mut policy = ptr::null_mut();
            let bad_policy = c("{\"schema\":\"pca.policy.v0\"}");
            assert_eq!(pca_policy_new(bad_policy.as_ptr(), &mut policy), ERROR);
            assert!(policy.is_null());
            assert!(last_error().contains("invalid policy"));
            assert_eq!(pca_policy_new(ptr::null(), &mut policy), ERROR);
            assert!(last_error().contains("null"));
            assert_eq!(pca_policy_new(bad_policy.as_ptr(), ptr::null_mut()), ERROR);

            let policy_json = c(&example("examples/policy.json"));
            assert_eq!(pca_policy_new(policy_json.as_ptr(), &mut policy), OK);
            let action_json = c(&example("examples/action_allow.json"));
            let bad_action = c("{");
            let mut out = ptr::null_mut();
            assert_eq!(
                pca_policy_decide(policy, bad_action.as_ptr(), ptr::null(), &mut out),
                ERROR
            );
            assert!(out.is_null());
            assert!(last_error().contains("invalid action JSON"));
            assert_eq!(
                pca_policy_decide(ptr::null(), action_json.as_ptr(), ptr::null(), &mut out),
                ERROR
            );
            assert!(last_error().contains("policy is null"));
            assert_eq!(
                pca_policy_decide(policy, action_json.as_ptr(), ptr::null(), ptr::null_mut()),
                ERROR
            );
            pca_policy_free(policy);
        }
    }
}
