//! Raw C ABI declarations shared with the Mosquitto shim.
//!
//! These types intentionally stay close to the C layout. Higher-level modules
//! convert them into owned Rust values before applying business logic.

use std::borrow::Cow;
use std::ffi::CStr;

use libc::{c_char, c_int, c_void};

// These types mirror the C shim ABI exactly. They stay intentionally minimal so
// the rest of the crate can convert into safer Rust-owned representations.
#[allow(non_camel_case_types)]
#[repr(C)]
pub struct mosquitto_opt {
    pub key: *const c_char,
    pub value: *const c_char,
}

#[allow(non_camel_case_types)]
/// Broker log callback signature supplied by the C shim.
pub type rust_auth_log_callback_fn =
    Option<extern "C" fn(level: c_int, message: *const c_char, userdata: *mut c_void)>;

#[allow(non_camel_case_types)]
#[repr(C)]
// Opaque token passed back to C. Only Rust ever knows the concrete layout.
pub struct rust_auth_core_handle {
    _private: [u8; 0],
}

#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
// Ordering matters because the core treats lower numeric values as higher-severity logs.
pub enum rust_auth_log_level {
    RUST_AUTH_LOG_LEVEL_ERROR = 0,
    RUST_AUTH_LOG_LEVEL_WARNING = 1,
    RUST_AUTH_LOG_LEVEL_INFO = 2,
    RUST_AUTH_LOG_LEVEL_DEBUG = 3,
}

#[allow(non_camel_case_types)]
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
// These values intentionally align with the legacy plugin's grant/reject/error tri-state.
pub enum rust_auth_auth_result {
    RUST_AUTH_AUTH_RESULT_REJECTED = 0,
    RUST_AUTH_AUTH_RESULT_GRANTED = 1,
    RUST_AUTH_AUTH_RESULT_ERROR = 2,
}

#[allow(non_camel_case_types)]
#[repr(C)]
// Raw configuration snapshot passed from the C shim during startup.
pub struct rust_auth_core_config {
    pub plugin_name: *const c_char,
    pub plugin_api_version: u32,
    pub broker_version: *const c_char,
    pub options: *const mosquitto_opt,
    pub option_count: c_int,
    pub http_timeout_ms: c_int,
    pub shutdown_timeout_ms: c_int,
    pub auth_cache_seconds: c_int,
    pub acl_cache_seconds: c_int,
    pub auth_jitter_seconds: c_int,
    pub acl_jitter_seconds: c_int,
    pub cache_sweep_minutes: c_int,
    pub cache_enabled: bool,
    pub cache_refresh: bool,
    pub cache_reset: bool,
    pub log_level: rust_auth_log_level,
    pub log_to_broker: bool,
    pub log_to_stderr: bool,
    pub log_callback: rust_auth_log_callback_fn,
    pub log_callback_userdata: *mut c_void,
}

#[allow(non_camel_case_types)]
#[repr(C)]
// Username/password auth callback payload.
pub struct rust_auth_auth_user_request {
    pub username: *const c_char,
    pub password: *const c_char,
    pub client_id: *const c_char,
}

#[allow(non_camel_case_types)]
#[repr(C)]
// ACL callback payload. `access` uses Mosquitto's integer constants.
pub struct rust_auth_auth_acl_request {
    pub username: *const c_char,
    pub client_id: *const c_char,
    pub topic: *const c_char,
    pub access: c_int,
}

/// Successful completion status returned through the C ABI.
pub const MOSQ_ERR_SUCCESS: c_int = 0;
/// Invalid-input status returned when pointers or configuration are malformed.
pub const MOSQ_ERR_INVAL: c_int = 3;

// Minimal subset of broker log levels needed by the shim callback.
/// Broker info log level used by the optional log callback.
pub const MOSQ_LOG_INFO: c_int = 0x01;
/// Broker warning log level used by the optional log callback.
pub const MOSQ_LOG_WARNING: c_int = 0x04;
/// Broker error log level used by the optional log callback.
pub const MOSQ_LOG_ERR: c_int = 0x08;
/// Broker debug log level used by the optional log callback.
pub const MOSQ_LOG_DEBUG: c_int = 0x10;

/// Converts a possibly-null C string pointer to a lossy Rust string view.
pub(crate) fn c_string_lossy_or_empty<'a>(ptr: *const c_char) -> Cow<'a, str> {
    if ptr.is_null() {
        return Cow::Borrowed("");
    }

    // SAFETY: Callers only pass pointers received from the C shim. The pointer
    // is expected to reference a live NUL-terminated string for the duration of
    // the current FFI callback or startup call.
    unsafe { CStr::from_ptr(ptr) }.to_string_lossy()
}

/// Converts a possibly-null C string pointer to an owned Rust string.
pub(crate) fn c_string_or_empty(ptr: *const c_char) -> String {
    c_string_lossy_or_empty(ptr).into_owned()
}

/// Converts a possibly-null C string pointer to raw bytes without the trailing NUL.
pub(crate) fn c_bytes_or_empty<'a>(ptr: *const c_char) -> &'a [u8] {
    if ptr.is_null() {
        return &[];
    }

    // SAFETY: Callers only pass pointers received from the C shim. The pointer
    // is expected to reference a live NUL-terminated string for the duration of
    // the current FFI callback or startup call.
    unsafe { CStr::from_ptr(ptr) }.to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn c_helpers_handle_null_and_non_utf8_inputs() {
        let invalid_utf8 = CString::new(b"secret\xff".to_vec()).expect("cstring");

        assert_eq!(c_string_lossy_or_empty(std::ptr::null()), "");
        assert_eq!(c_string_or_empty(std::ptr::null()), "");
        assert_eq!(c_bytes_or_empty(std::ptr::null()), b"");

        assert_eq!(c_string_lossy_or_empty(invalid_utf8.as_ptr()), "secret\u{fffd}");
        assert_eq!(c_string_or_empty(invalid_utf8.as_ptr()), "secret\u{fffd}");
        assert_eq!(c_bytes_or_empty(invalid_utf8.as_ptr()), b"secret\xff");
    }
}
