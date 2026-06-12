//! C ABI entry points for the Rust auth core.
//!
//! The crate is structured in layers: `ffi` defines the raw ABI, `config`
//! normalizes broker options, `backend` implements the concrete auth providers,
//! and `core` coordinates lifecycle, logging, and caching. This file keeps the
//! exported symbols intentionally thin so the unsafe surface stays small.
//!
//! # Go / TypeScript orientation
//!
//! In Go you expose C-callable symbols via `//export FunctionName` in a cgo
//! file.  In TypeScript/Node you use `napi_register_module_v1` or a binding
//! generator.  Here, `pub extern "C" fn` combined with `#[unsafe(no_mangle)]`
//! does the same job: it prevents Rust's name-mangling (which would otherwise turn
//! `rust_auth_core_create` into something like
//! `_ZN8mymodule17rust_auth_core_create...`) so the C linker can find the
//! symbol by its plain name.
//!
//! # Panic safety
//!
//! Rust panics must not unwind across an FFI boundary — doing so is undefined
//! behavior (similar to a Go goroutine panic escaping past a `recover()`
//! boundary into C).  The `ffi_catch_or` / `ffi_catch_void` helpers wrap every
//! exported function body in `std::panic::catch_unwind` so any unexpected panic
//! is converted into a safe error return instead of crashing the broker.

mod backend;
mod cache;
mod config;
mod core;
mod ffi;
mod http_client;

use core::RustAuthCoreHandle;

use libc::{c_char, c_void};
use std::panic::{self, AssertUnwindSafe};

use crate::ffi::{
    MOSQ_ERR_INVAL, MOSQ_ERR_SUCCESS, rust_auth_auth_acl_request, rust_auth_auth_result,
    rust_auth_auth_user_request, rust_auth_core_config, rust_auth_core_handle,
    rust_auth_log_callback_fn, rust_auth_log_level,
};

const RUST_AUTH_PLUGIN_VERSION_CSTR: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

// The Rust crate exports the exact C ABI surface the shim expects. Each entry
// point is intentionally thin: validate raw pointers, translate the opaque
// handle, then hand control to the safe Rust core.

// Converts the opaque C handle pointer back to a Rust reference.
// The `'a` lifetime annotation means the returned reference is only valid for
// the same scope as the raw pointer — Rust's borrow checker enforces this
// statically.  In Go you'd do `(*RustAuthCoreHandle)(unsafe.Pointer(handle))`;
// in TypeScript with napi you'd call `napi_unwrap`.
unsafe fn as_handle<'a>(handle: *mut rust_auth_core_handle) -> Option<&'a RustAuthCoreHandle> {
    if handle.is_null() {
        return None;
    }

    // SAFETY: `handle` was checked for null above, the pointer value comes from
    // `rust_auth_core_create`, and the returned shared borrow is used only for
    // the duration of the current exported ABI call without taking ownership.
    Some(unsafe { &*(handle as *mut RustAuthCoreHandle) })
}

// Executes the closure and returns its value; returns `default` if the closure
// panics.  This is the Rust equivalent of Go's `defer func() { recover() }()`
// pattern applied at an FFI boundary.  `AssertUnwindSafe` is needed because
// the compiler cannot statically prove that the raw-pointer data touched inside
// the closure is safe to abandon mid-panic; we manually assert it is.
fn ffi_catch_or<T, F>(default: T, f: F) -> T
where
    F: FnOnce() -> T,
{
    panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or(default)
}

// Like `ffi_catch_or` but for functions that return nothing (`()`).  Panics
// from void callbacks are silently discarded rather than propagated.
fn ffi_catch_void<F>(f: F)
where
    F: FnOnce(),
{
    let _ = panic::catch_unwind(AssertUnwindSafe(f));
}

#[unsafe(no_mangle)]
/// Marks the beginning of a broker callback so shutdown can wait for in-flight work.
///
/// # Safety
///
/// `handle` must be null or a live pointer returned by `rust_auth_core_create`.
pub unsafe extern "C" fn rust_auth_core_enter_callback(handle: *mut rust_auth_core_handle) -> bool {
    ffi_catch_or(false, || {
        let Some(handle) = (unsafe { as_handle(handle) }) else {
            return false;
        };

        handle.enter_callback()
    })
}

#[unsafe(no_mangle)]
/// Releases a callback slot previously acquired with `rust_auth_core_enter_callback`.
///
/// # Safety
///
/// `handle` must be null or a live pointer returned by `rust_auth_core_create`.
pub unsafe extern "C" fn rust_auth_core_leave_callback(handle: *mut rust_auth_core_handle) {
    ffi_catch_void(|| {
        let Some(handle) = (unsafe { as_handle(handle) }) else {
            return;
        };

        handle.leave_callback();
    });
}

#[unsafe(no_mangle)]
/// Switches the core into shutdown mode so new callbacks are rejected.
///
/// # Safety
///
/// `handle` must be null or a live pointer returned by `rust_auth_core_create`.
pub unsafe extern "C" fn rust_auth_core_begin_shutdown(handle: *mut rust_auth_core_handle) {
    ffi_catch_void(|| {
        let Some(handle) = (unsafe { as_handle(handle) }) else {
            return;
        };

        handle.begin_shutdown();
    });
}

#[unsafe(no_mangle)]
/// Replaces the broker log callback used for forwarding Rust log messages.
///
/// # Safety
///
/// `handle` must be null or a live pointer returned by `rust_auth_core_create`.
/// When `callback` is `Some`, `userdata` must remain valid for every callback
/// invocation that uses it.
pub unsafe extern "C" fn rust_auth_core_set_log_callback(
    handle: *mut rust_auth_core_handle,
    callback: rust_auth_log_callback_fn,
    userdata: *mut c_void,
) {
    ffi_catch_void(|| {
        let Some(handle) = (unsafe { as_handle(handle) }) else {
            return;
        };

        handle.set_log_callback(callback, userdata);
    });
}

#[unsafe(no_mangle)]
/// Forwards a broker-facing log line through the configured sinks.
///
/// # Safety
///
/// `handle` must be null or a live pointer returned by `rust_auth_core_create`.
/// `component` and `message` must be null or valid NUL-terminated C strings for
/// the duration of this call.
pub unsafe extern "C" fn rust_auth_core_log(
    handle: *mut rust_auth_core_handle,
    level: rust_auth_log_level,
    component: *const libc::c_char,
    message: *const libc::c_char,
) {
    ffi_catch_void(|| {
        let Some(handle) = (unsafe { as_handle(handle) }) else {
            return;
        };

        handle.log_message(level, component, message);
    });
}

#[unsafe(no_mangle)]
/// Returns the plugin version compiled from Cargo metadata.
pub extern "C" fn rust_auth_core_version() -> *const c_char {
    RUST_AUTH_PLUGIN_VERSION_CSTR.as_ptr() as *const c_char
}

#[unsafe(no_mangle)]
/// Creates the Rust core and returns an opaque handle for subsequent callbacks.
///
/// # Safety
///
/// `config` and `handle_out` may be null. When non-null, `config` must point to
/// a valid `rust_auth_core_config` for the duration of this call, including any
/// option strings it references, and `handle_out` must point to writable storage
/// for one handle pointer.
pub unsafe extern "C" fn rust_auth_core_create(
    config: *const rust_auth_core_config,
    handle_out: *mut *mut rust_auth_core_handle,
) -> libc::c_int {
    ffi_catch_or(MOSQ_ERR_INVAL, || {
        if config.is_null() || handle_out.is_null() {
            return MOSQ_ERR_INVAL;
        }

        // Construction parses and validates all plugin options up front so later
        // callbacks can stay on the fast path.
        // SAFETY: `config` was validated as non-null above and points to a
        // `rust_auth_core_config` owned by the C shim for the duration of this
        // startup call. `RustAuthCoreHandle::new` only borrows it while copying
        // or validating its contents.
        let core = match unsafe { RustAuthCoreHandle::new(&*config) } {
            Ok(core) => core,
            Err(rc) => return rc,
        };
        let raw = Box::into_raw(Box::new(core)) as *mut rust_auth_core_handle;

        // SAFETY: `handle_out` was validated as non-null above and points to
        // writable storage owned by the caller for this call. Writing `raw`
        // transfers ownership of the boxed core to the C side until destroy.
        unsafe {
            *handle_out = raw;
        }

        MOSQ_ERR_SUCCESS
    })
}

#[unsafe(no_mangle)]
/// Executes username/password authorization and writes the auth result to `result_out`.
///
/// # Safety
///
/// `handle` must be a live pointer returned by `rust_auth_core_create`.
/// `request` and `result_out` may be null. When non-null, `request` must point
/// to a valid request for this call and `result_out` must point to writable
/// storage for one auth result.
pub unsafe extern "C" fn rust_auth_core_auth_user(
    handle: *mut rust_auth_core_handle,
    request: *const rust_auth_auth_user_request,
    result_out: *mut rust_auth_auth_result,
) -> libc::c_int {
    ffi_catch_or(MOSQ_ERR_INVAL, || {
        // The C ABI returns a transport-style status code and writes the auth result
        // through an out-pointer to match Mosquitto's plugin calling convention.
        if request.is_null() || result_out.is_null() {
            return MOSQ_ERR_INVAL;
        }

        let Some(handle) = (unsafe { as_handle(handle) }) else {
            return MOSQ_ERR_INVAL;
        };

        // SAFETY: `request` and `result_out` were validated as non-null above.
        // Both are borrowed only for this call, and the auth result is written
        // exactly once into caller-owned out-pointer storage.
        unsafe {
            *result_out = handle.auth_user(&*request);
        }

        MOSQ_ERR_SUCCESS
    })
}

#[unsafe(no_mangle)]
/// Executes ACL authorization and writes the auth result to `result_out`.
///
/// # Safety
///
/// `handle` must be a live pointer returned by `rust_auth_core_create`.
/// `request` and `result_out` may be null. When non-null, `request` must point
/// to a valid request for this call and `result_out` must point to writable
/// storage for one auth result.
pub unsafe extern "C" fn rust_auth_core_auth_acl(
    handle: *mut rust_auth_core_handle,
    request: *const rust_auth_auth_acl_request,
    result_out: *mut rust_auth_auth_result,
) -> libc::c_int {
    ffi_catch_or(MOSQ_ERR_INVAL, || {
        if request.is_null() || result_out.is_null() {
            return MOSQ_ERR_INVAL;
        }

        let Some(handle) = (unsafe { as_handle(handle) }) else {
            return MOSQ_ERR_INVAL;
        };

        // SAFETY: `request` and `result_out` were validated as non-null above.
        // Both are borrowed only for this call, and the auth result is written
        // exactly once into caller-owned out-pointer storage.
        unsafe {
            *result_out = handle.auth_acl(&*request);
        }

        MOSQ_ERR_SUCCESS
    })
}

#[unsafe(no_mangle)]
/// Destroys the opaque core handle after waiting briefly for callbacks to drain.
///
/// # Safety
///
/// `handle` must be null or a pointer returned by `rust_auth_core_create`.
/// A non-null handle must be destroyed exactly once, and no other thread may use
/// it after this call begins.
pub unsafe extern "C" fn rust_auth_core_destroy(handle: *mut rust_auth_core_handle) {
    ffi_catch_void(|| {
        if handle.is_null() {
            return;
        }

        // Destruction consumes the Box so the core can wait for in-flight callbacks
        // before backend cleanup runs.
        // SAFETY: `handle` is the exact pointer returned by
        // `rust_auth_core_create`. Destroy is the one place that reclaims that
        // allocation, so ownership returns to Rust exactly once here.
        let core = unsafe { Box::from_raw(handle as *mut RustAuthCoreHandle) };
        core.destroy_wait();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Backend;
    use libc::c_int;
    use std::ffi::CString;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct MockCounts {
        auth_user: AtomicUsize,
        auth_acl: AtomicUsize,
        cleanup: AtomicUsize,
    }

    struct MockBackend {
        counts: Arc<MockCounts>,
        auth_user_result: rust_auth_auth_result,
        auth_acl_result: rust_auth_auth_result,
    }

    impl Backend for MockBackend {
        fn auth_user(&self, _request: &rust_auth_auth_user_request) -> rust_auth_auth_result {
            self.counts.auth_user.fetch_add(1, Ordering::SeqCst);
            self.auth_user_result
        }

        fn auth_acl(&self, _request: &rust_auth_auth_acl_request) -> rust_auth_auth_result {
            self.counts.auth_acl.fetch_add(1, Ordering::SeqCst);
            self.auth_acl_result
        }

        fn cleanup(&self) {
            self.counts.cleanup.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn make_mock_handle(
        auth_user_result: rust_auth_auth_result,
        auth_acl_result: rust_auth_auth_result,
    ) -> (*mut rust_auth_core_handle, Arc<MockCounts>) {
        let counts = Arc::new(MockCounts::default());
        let backend = Box::new(MockBackend {
            counts: Arc::clone(&counts),
            auth_user_result,
            auth_acl_result,
        });
        let handle = Box::into_raw(Box::new(RustAuthCoreHandle::from_backend_for_tests(
            backend,
            false,
            false,
            30,
            30,
            rust_auth_log_level::RUST_AUTH_LOG_LEVEL_DEBUG,
            false,
        ))) as *mut rust_auth_core_handle;
        (handle, counts)
    }

    fn make_http_create_config(
        options: &[ffi::mosquitto_opt],
        broker_version: &CString,
    ) -> rust_auth_core_config {
        rust_auth_core_config {
            plugin_name: std::ptr::null(),
            plugin_api_version: 1,
            broker_version: broker_version.as_ptr(),
            options: options.as_ptr(),
            option_count: options.len() as c_int,
            http_timeout_ms: 5_000,
            shutdown_timeout_ms: 1_000,
            auth_cache_seconds: 30,
            acl_cache_seconds: 30,
            auth_jitter_seconds: 0,
            acl_jitter_seconds: 0,
            cache_sweep_minutes: 5,
            cache_enabled: false,
            cache_refresh: false,
            cache_reset: false,
            log_level: rust_auth_log_level::RUST_AUTH_LOG_LEVEL_INFO,
            log_to_broker: false,
            log_to_stderr: false,
            log_callback: None,
            log_callback_userdata: std::ptr::null_mut(),
        }
    }

    fn make_options(entries: &[(&str, &str)]) -> (Vec<CString>, Vec<ffi::mosquitto_opt>) {
        let mut strings = Vec::with_capacity(entries.len() * 2);
        let mut options = Vec::with_capacity(entries.len());

        for (key, value) in entries {
            let key_c = CString::new(*key).expect("cstring");
            let value_c = CString::new(*value).expect("cstring");
            options.push(ffi::mosquitto_opt {
                key: key_c.as_ptr(),
                value: value_c.as_ptr(),
            });
            strings.push(key_c);
            strings.push(value_c);
        }

        (strings, options)
    }

    #[test]
    fn create_rejects_null_inputs() {
        let mut handle_out: *mut rust_auth_core_handle = std::ptr::null_mut();

        // SAFETY: This deliberately passes null pointers to verify ABI validation.
        assert_eq!(
            unsafe { rust_auth_core_create(std::ptr::null(), &mut handle_out) },
            MOSQ_ERR_INVAL
        );
        let config = rust_auth_core_config {
            plugin_name: std::ptr::null(),
            plugin_api_version: 1,
            broker_version: std::ptr::null(),
            options: std::ptr::null(),
            option_count: 0,
            http_timeout_ms: 0,
            shutdown_timeout_ms: 0,
            auth_cache_seconds: 0,
            acl_cache_seconds: 0,
            auth_jitter_seconds: 0,
            acl_jitter_seconds: 0,
            cache_sweep_minutes: 0,
            cache_enabled: false,
            cache_refresh: false,
            cache_reset: false,
            log_level: rust_auth_log_level::RUST_AUTH_LOG_LEVEL_INFO,
            log_to_broker: false,
            log_to_stderr: false,
            log_callback: None,
            log_callback_userdata: std::ptr::null_mut(),
        };
        // SAFETY: This deliberately passes a null out-pointer to verify ABI validation.
        assert_eq!(
            unsafe { rust_auth_core_create(&config, std::ptr::null_mut()) },
            MOSQ_ERR_INVAL
        );
    }

    #[test]
    fn create_and_destroy_succeed_with_valid_http_config() {
        let (_strings, options) = make_options(&[
            ("backends", "http"),
            ("http_host", "backend"),
            ("http_port", "5081"),
            ("http_getuser_uri", "/user"),
            ("http_aclcheck_uri", "/acl"),
        ]);
        let broker_version = CString::new("2.1.0").expect("cstring");
        let config = make_http_create_config(&options, &broker_version);
        let mut handle_out: *mut rust_auth_core_handle = std::ptr::null_mut();

        // SAFETY: `config` and `handle_out` point to valid storage for this call.
        assert_eq!(
            unsafe { rust_auth_core_create(&config, &mut handle_out) },
            MOSQ_ERR_SUCCESS
        );
        assert!(!handle_out.is_null());

        // SAFETY: `handle_out` was returned by create above and is destroyed once.
        unsafe { rust_auth_core_destroy(handle_out) };
    }

    #[test]
    fn auth_user_rejects_null_request_and_result() {
        let (handle, _counts) = make_mock_handle(
            rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
        );
        let username = CString::new("alice").expect("cstring");
        let password = CString::new("secret").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let request = rust_auth_auth_user_request {
            username: username.as_ptr(),
            password: password.as_ptr(),
            client_id: client_id.as_ptr(),
        };
        let mut result = rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;

        // SAFETY: This deliberately passes a null request to verify ABI validation.
        assert_eq!(
            unsafe { rust_auth_core_auth_user(handle, std::ptr::null(), &mut result) },
            MOSQ_ERR_INVAL
        );
        // SAFETY: This deliberately passes a null result pointer to verify ABI validation.
        assert_eq!(
            unsafe { rust_auth_core_auth_user(handle, &request, std::ptr::null_mut()) },
            MOSQ_ERR_INVAL
        );

        // SAFETY: `handle` was allocated by the test helper and is destroyed once.
        unsafe { rust_auth_core_destroy(handle) };
    }

    #[test]
    fn auth_user_forwards_to_core_and_writes_result() {
        let (handle, counts) = make_mock_handle(
            rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED,
        );
        let username = CString::new("alice").expect("cstring");
        let password = CString::new("secret").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let request = rust_auth_auth_user_request {
            username: username.as_ptr(),
            password: password.as_ptr(),
            client_id: client_id.as_ptr(),
        };
        let mut result = rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;

        // SAFETY: `handle`, `request`, and `result` are valid for this call.
        assert_eq!(
            unsafe { rust_auth_core_auth_user(handle, &request, &mut result) },
            MOSQ_ERR_SUCCESS
        );
        assert_eq!(result, rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED);
        assert_eq!(counts.auth_user.load(Ordering::SeqCst), 1);

        // SAFETY: `handle` was allocated by the test helper and is destroyed once.
        unsafe { rust_auth_core_destroy(handle) };
        assert_eq!(counts.cleanup.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn auth_acl_rejects_null_request_and_result() {
        let (handle, _counts) = make_mock_handle(
            rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
        );
        let username = CString::new("alice").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let topic = CString::new("topic/1").expect("cstring");
        let request = rust_auth_auth_acl_request {
            username: username.as_ptr(),
            client_id: client_id.as_ptr(),
            topic: topic.as_ptr(),
            access: 2,
        };
        let mut result = rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;

        // SAFETY: This deliberately passes a null request to verify ABI validation.
        assert_eq!(
            unsafe { rust_auth_core_auth_acl(handle, std::ptr::null(), &mut result) },
            MOSQ_ERR_INVAL
        );
        // SAFETY: This deliberately passes a null result pointer to verify ABI validation.
        assert_eq!(
            unsafe { rust_auth_core_auth_acl(handle, &request, std::ptr::null_mut()) },
            MOSQ_ERR_INVAL
        );

        // SAFETY: `handle` was allocated by the test helper and is destroyed once.
        unsafe { rust_auth_core_destroy(handle) };
    }

    #[test]
    fn auth_acl_forwards_to_core_and_writes_result() {
        let (handle, counts) = make_mock_handle(
            rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED,
        );
        let username = CString::new("alice").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let topic = CString::new("topic/1").expect("cstring");
        let request = rust_auth_auth_acl_request {
            username: username.as_ptr(),
            client_id: client_id.as_ptr(),
            topic: topic.as_ptr(),
            access: 2,
        };
        let mut result = rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;

        // SAFETY: `handle`, `request`, and `result` are valid for this call.
        assert_eq!(
            unsafe { rust_auth_core_auth_acl(handle, &request, &mut result) },
            MOSQ_ERR_SUCCESS
        );
        assert_eq!(
            result,
            rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED
        );
        assert_eq!(counts.auth_acl.load(Ordering::SeqCst), 1);

        // SAFETY: `handle` was allocated by the test helper and is destroyed once.
        unsafe { rust_auth_core_destroy(handle) };
        assert_eq!(counts.cleanup.load(Ordering::SeqCst), 1);
    }
}
