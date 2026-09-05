//! Raw C ABI declarations shared with the Mosquitto shim.
//!
//! These types intentionally stay close to the C layout. Higher-level modules
//! convert them into owned Rust values before applying business logic.
//!
use std::borrow::Cow;
use std::ffi::CStr;

use libc::{c_char, c_int, c_void};

// These types mirror the C shim ABI exactly. They stay intentionally minimal so
// the rest of the crate can convert into safer Rust-owned representations.

// C ABI names intentionally use the same snake_case spelling as the shim.
#[allow(non_camel_case_types)]
// `#[repr(C)]` tells the compiler to lay out struct fields exactly as C would.
// Without it Rust may reorder or pad fields for optimisation, breaking ABI
// compatibility with the C shim.
#[repr(C)]
pub struct mosquitto_opt {
    // `*const c_char` is a pointer to a NUL-terminated byte array — the C
    // string type.  There is no ownership implied; the C shim keeps the memory
    // alive for the duration of the callback.
    pub key: *const c_char,
    pub value: *const c_char,
}

// `Option<extern "C" fn(...)>` is a nullable C-convention function pointer.
// `extern "C"` specifies the calling convention (how args/return values are
// passed in registers), matching what the C side expects.
#[allow(non_camel_case_types)]
/// Broker log callback signature supplied by the C shim.
pub type rust_auth_log_callback_fn =
    Option<extern "C" fn(level: c_int, message: *const c_char, userdata: *mut c_void)>;

#[allow(non_camel_case_types)]
#[repr(C)]
// Opaque token passed back to C. Only Rust ever knows the concrete layout.
// The zero-sized `_private` field prevents C code from allocating or copying
// the struct; it can only hold a pointer to it.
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
// These values align with the C shim's grant/reject/error tri-state.
pub enum rust_auth_auth_result {
    RUST_AUTH_AUTH_RESULT_REJECTED = 0,
    RUST_AUTH_AUTH_RESULT_GRANTED = 1,
    RUST_AUTH_AUTH_RESULT_ERROR = 2,
}

#[allow(non_camel_case_types)]
#[repr(C)]
// Raw configuration snapshot passed from the C shim during startup.
// All pointer fields (`*const c_char`, `*const mosquitto_opt`) are only valid
// for the duration of the `rust_auth_core_create` call; the `config` module
// copies anything it needs into owned Rust strings immediately.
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
    pub cache_enabled: bool,
    pub cache_refresh: bool,
    pub log_level: rust_auth_log_level,
    pub log_to_broker: bool,
    pub log_to_stderr: bool,
    pub log_callback: rust_auth_log_callback_fn,
    // Untyped context pointer passed through to the logging callback.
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
///
/// The return type `Cow<'a, str>` ("clone-on-write") is either a borrowed `&str`
/// slice (zero-copy, like a Go string header over existing bytes) or an owned
/// `String` (heap-allocated, like Go's string when you need a copy).  Callers
/// that only need to read the value get a zero-copy borrow; callers that need to
/// store or modify it call `.into_owned()` to get an owned `String`.
/// Invalid UTF-8 bytes are replaced with the U+FFFD replacement character
/// rather than failing.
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
///
/// Compared to `c_string_lossy_or_empty` this always returns a heap-allocated
/// `String`. Prefer the lossy variant when a borrow is enough to avoid the
/// allocation.
pub(crate) fn c_string_or_empty(ptr: *const c_char) -> String {
    c_string_lossy_or_empty(ptr).into_owned()
}

/// Converts a possibly-null C string pointer to raw bytes without the trailing NUL.
///
/// Returns bytes rather than a string so non-UTF-8 passwords are passed through
/// unchanged to hash functions.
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

        assert_eq!(
            c_string_lossy_or_empty(invalid_utf8.as_ptr()),
            "secret\u{fffd}"
        );
        assert_eq!(c_string_or_empty(invalid_utf8.as_ptr()), "secret\u{fffd}");
        assert_eq!(c_bytes_or_empty(invalid_utf8.as_ptr()), b"secret\xff");
    }
}
