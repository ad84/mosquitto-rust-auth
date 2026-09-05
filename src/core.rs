//! Runtime coordinator for lifecycle, logging, and caching.
//!
//! Backends only answer auth questions. The core owns the broker-facing state:
//! callback admission during shutdown, result caching, log forwarding, and the
//! opaque handle passed over the C ABI.
//!
//! # Go / TypeScript orientation
//!
//! Think of this module as the "runtime glue" layer.  In Go you might have a
//! central `Server` struct holding a `sync.Mutex`, a `sync.Cond`, and an
//! interface value.  The Rust equivalents used here are:
//!
//! - `Arc<T>` — an atomically reference-counted smart pointer.  Like Go's
//!   garbage collector, it keeps shared data alive as long as anyone holds a
//!   copy, but it works through explicit reference counts rather than a GC.
//!   In TypeScript terms it is similar to sharing an object reference across
//!   closures, except the lifetime is statically tracked by the compiler.
//!
//! - `Mutex<T>` — unlike Go's `sync.Mutex`, Rust's `Mutex` *owns* the
//!   protected data.  You cannot access the inner value without calling
//!   `.lock()`, which returns a `MutexGuard` that auto-releases on drop (like
//!   Go's `defer mu.Unlock()`).  This makes it impossible to forget unlocking.
//!
//! - `Condvar` — a condition variable paired with the mutex above.  Equivalent
//!   to Go's `sync.Cond`.  Used here to block `destroy` until all in-flight
//!   callbacks have finished, similar to a `sync.WaitGroup` countdown to zero.
//!
//! - `Box<dyn Backend>` — a heap-allocated value that implements the `Backend`
//!   trait (interface).  `Box` = Go `new(T)` or TS `new T()` stored on the
//!   heap.  `dyn Backend` = Go `Backend` interface or TS `Backend` type —
//!   dynamic dispatch decided at runtime.

use std::ffi::CString;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hex::encode as hex_encode;
use libc::{c_char, c_int, c_void};
use sha2::{Digest, Sha256};

use crate::backend::{self, Backend};
use crate::cache::{CacheBucket, CacheService, build_cache_service};
use crate::config::RustAuthConfig;
use crate::ffi;
use crate::http_client::TransportDebugLogger;

#[cfg(test)]
use crate::cache::build_cache_service_for_tests;

// The core owns all cross-cutting behavior shared by every backend: callback
// lifetime tracking, shutdown coordination, logging, and auth result caching.
// In Go this would be a plain `const` / `iota` block; Rust uses a typed enum so
// the compiler rejects invalid state transitions at compile time.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Lifecycle {
    Running,
    Stopping,
    Stopped,
}

// Tracks whether new callbacks may enter and how many are currently active so
// destroy can wait for in-flight work to drain.
// Held inside `Mutex<RuntimeState>` so both fields are updated atomically.
struct RuntimeState {
    lifecycle: Lifecycle,
    active_callbacks: i32,
}

// Broker logging is optional and can be reconfigured after startup, so the
// callback pointer and userdata live behind a mutex.
// `AtomicPtr` allows the userdata pointer to be updated from another thread
// without taking the full mutex lock — it is Rust's equivalent to Go's
// `atomic.Pointer[T]` or `sync/atomic.StorePointer`.
struct LogSink {
    callback: ffi::rust_auth_log_callback_fn,
    userdata: AtomicPtr<c_void>,
}

impl LogSink {
    fn new(callback: ffi::rust_auth_log_callback_fn, userdata: *mut c_void) -> Self {
        Self {
            callback,
            userdata: AtomicPtr::new(userdata),
        }
    }

    #[cfg(test)]
    fn set(&mut self, callback: ffi::rust_auth_log_callback_fn, userdata: *mut c_void) {
        self.callback = callback;
        self.userdata.store(userdata, Ordering::Relaxed);
    }

    fn snapshot(&self) -> (ffi::rust_auth_log_callback_fn, *mut c_void) {
        (self.callback, self.userdata.load(Ordering::Relaxed))
    }
}

struct CoreLogger {
    level: ffi::rust_auth_log_level,
    log_to_broker: bool,
    log_to_stderr: bool,
    log_sink: Mutex<LogSink>,
}

impl CoreLogger {
    fn new(
        level: ffi::rust_auth_log_level,
        log_to_broker: bool,
        log_to_stderr: bool,
        callback: ffi::rust_auth_log_callback_fn,
        userdata: *mut c_void,
    ) -> Self {
        Self {
            level,
            log_to_broker,
            log_to_stderr,
            log_sink: Mutex::new(LogSink::new(callback, userdata)),
        }
    }

    #[cfg(test)]
    fn set_log_callback(&self, callback: ffi::rust_auth_log_callback_fn, userdata: *mut c_void) {
        let mut sink = self.log_sink.lock().unwrap_or_else(|e| e.into_inner());
        sink.set(callback, userdata);
    }

    fn level_enabled(&self, level: ffi::rust_auth_log_level) -> bool {
        level <= self.level
    }

    fn map_broker_log_level(level: ffi::rust_auth_log_level) -> c_int {
        match level {
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_ERROR => ffi::MOSQ_LOG_ERR,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_WARNING => ffi::MOSQ_LOG_WARNING,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_INFO => ffi::MOSQ_LOG_INFO,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_DEBUG => ffi::MOSQ_LOG_DEBUG,
        }
    }

    fn log_message(
        &self,
        level: ffi::rust_auth_log_level,
        component: *const c_char,
        message: *const c_char,
    ) {
        if !self.level_enabled(level) {
            return;
        }

        // Replace embedded NULs before forwarding to C APIs or stderr so the log
        // sink never observes truncated or malformed lines.
        let component_text = ffi::c_string_lossy_or_empty(component);
        let message_text = ffi::c_string_lossy_or_empty(message);
        let line = format!("[{}] {}", component_text, message_text).replace('\0', " ");

        let (callback, userdata) = {
            let sink = self.log_sink.lock().unwrap_or_else(|e| e.into_inner());
            sink.snapshot()
        };

        if self.log_to_broker
            && let Some(cb) = callback
            && let Ok(c_line) = CString::new(line.as_str())
        {
            cb(Self::map_broker_log_level(level), c_line.as_ptr(), userdata);
        }

        if self.log_to_stderr {
            eprintln!("{}", line);
        }
    }

    fn log_text(&self, level: ffi::rust_auth_log_level, component: &str, message: &str) {
        let component_c = match CString::new(component) {
            Ok(value) => value,
            Err(_) => return,
        };
        let message_c = match CString::new(message) {
            Ok(value) => value,
            Err(_) => return,
        };

        self.log_message(level, component_c.as_ptr(), message_c.as_ptr());
    }
}

// `impl TransportDebugLogger for CoreLogger` satisfies the `TransportDebugLogger`
// interface (trait) for `CoreLogger`.  In Go this would be implicit — any type
// with the right methods automatically satisfies an interface.  In Rust you
// write an explicit `impl Trait for Type` block; the compiler then checks the
// method signatures match.
impl TransportDebugLogger for CoreLogger {
    fn is_debug_enabled(&self) -> bool {
        self.level_enabled(ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_DEBUG)
    }

    fn debug(&self, message: &str) {
        self.log_text(
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_DEBUG,
            "http_transport",
            message,
        );
    }
}

// This is the single object referenced through the opaque C handle.
// Its fields use several Rust ownership patterns worth noting:
//
// - `Mutex<RuntimeState>` — the mutex *owns* the state it guards.  The borrow
//   checker statically prevents accessing `RuntimeState` without locking first.
//
// - `Arc<dyn CacheService>` — a shared-ownership (`Arc`) pointer to a
//   heap-allocated value whose concrete type is hidden behind the `CacheService`
//   trait (dynamic dispatch).  `Arc` is thread-safe reference counting; `Rc`
//   would be the single-threaded variant.  In Go the equivalent is an interface
//   value shared via pointer; in TypeScript it is an object conforming to an
//   interface passed by reference.
//
// - `Box<dyn Backend>` — sole ownership (`Box`) of a heap-allocated trait object.
//   Unlike `Arc`, only one `Box` owner exists at a time, and dropping it frees
//   the memory.  Go's `new(BackendImpl)` returning an interface value is the
//   closest analogy.
pub struct RustAuthCoreHandle {
    runtime: Mutex<RuntimeState>,
    lifecycle_cv: Condvar,
    shutdown_timeout_ms: i32,
    cache_enabled: bool,
    auth_cache_seconds: i32,
    acl_cache_seconds: i32,
    cache: Arc<dyn CacheService>,
    logger: Arc<CoreLogger>,
    backend: Box<dyn Backend>,
}

impl RustAuthCoreHandle {
    /// Creates the runtime core from the startup configuration supplied by the shim.
    pub fn new(config: &ffi::rust_auth_core_config) -> Result<Self, c_int> {
        // Option parsing and backend construction happen once so callback paths can
        // assume validated configuration and owned strings.
        let parsed_config = RustAuthConfig::from_ffi(config)?;
        let logger = Arc::new(CoreLogger::new(
            parsed_config.log_level,
            parsed_config.log_to_broker,
            parsed_config.log_to_stderr,
            config.log_callback,
            config.log_callback_userdata,
        ));
        let transport_logger: Arc<dyn TransportDebugLogger> = logger.clone();
        let backend = backend::create_backend(&parsed_config, transport_logger)?;

        let auth_cache_seconds = parsed_config.auth_cache_seconds.max(0);
        let acl_cache_seconds = parsed_config.acl_cache_seconds.max(0);
        let cache = build_cache_service(&parsed_config);

        if parsed_config.option("cache_sweep_minutes").is_some() {
            logger.log_text(
                ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_WARNING,
                "cache",
                "the cache_sweep_minutes option is deprecated and ignored; Moka eviction handles expiry internally",
            );
        }
        logger.log_text(
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_INFO,
            "cache",
            "max 65536 entries per bucket (auth user, auth acl)",
        );

        Ok(Self {
            runtime: Mutex::new(RuntimeState {
                lifecycle: Lifecycle::Running,
                active_callbacks: 0,
            }),
            lifecycle_cv: Condvar::new(),
            shutdown_timeout_ms: parsed_config.shutdown_timeout_ms.max(1),
            cache_enabled: parsed_config.cache_enabled,
            auth_cache_seconds,
            acl_cache_seconds,
            cache,
            logger,
            backend,
        })
    }

    #[cfg(test)]
    pub(crate) fn from_backend_for_tests(
        backend: Box<dyn Backend>,
        cache_enabled: bool,
        cache_refresh: bool,
        auth_cache_seconds: i32,
        acl_cache_seconds: i32,
        log_level: ffi::rust_auth_log_level,
        log_to_broker: bool,
    ) -> Self {
        let cache = build_cache_service_for_tests(
            cache_refresh,
            auth_cache_seconds,
            acl_cache_seconds,
            0,
            0,
        );
        let logger = Arc::new(CoreLogger::new(
            log_level,
            log_to_broker,
            false,
            None,
            std::ptr::null_mut(),
        ));

        Self {
            runtime: Mutex::new(RuntimeState {
                lifecycle: Lifecycle::Running,
                active_callbacks: 0,
            }),
            lifecycle_cv: Condvar::new(),
            shutdown_timeout_ms: 1,
            cache_enabled,
            auth_cache_seconds,
            acl_cache_seconds,
            cache,
            logger,
            backend,
        }
    }

    /// Tries to admit a callback while the core is still accepting work.
    pub fn enter_callback(&self) -> bool {
        let mut state = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        if state.lifecycle != Lifecycle::Running {
            return false;
        }

        state.active_callbacks += 1;
        true
    }

    /// Signals that a callback has finished and may unblock shutdown.
    pub fn leave_callback(&self) {
        // Callback accounting is defensive because the C shim can call leave on
        // error paths where the corresponding enter may have been rejected.
        let mut state = self.runtime.lock().unwrap_or_else(|e| e.into_inner());

        if state.active_callbacks > 0 {
            state.active_callbacks -= 1;
        }

        if state.lifecycle != Lifecycle::Running && state.active_callbacks == 0 {
            self.lifecycle_cv.notify_all();
        }
    }

    /// Prevents new callbacks from entering while existing ones are allowed to finish.
    pub fn begin_shutdown(&self) {
        // Shutdown is cooperative: block new callbacks immediately, then let the
        // owner decide how long destroy should wait for active work.
        let mut state = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        if state.lifecycle == Lifecycle::Running {
            state.lifecycle = Lifecycle::Stopping;
        }
        if state.active_callbacks == 0 {
            self.lifecycle_cv.notify_all();
        }
    }

    /// Waits for active callbacks to drain, then runs backend cleanup exactly once.
    ///
    /// `self` is consumed by value (not `&self`) because this function takes
    /// ownership and drops the handle.  In Go you'd use a finalizer or explicit
    /// `Close()` method; in TypeScript you'd use a `[Symbol.dispose]` method.
    /// Taking `self` by value makes it a compile-time error to use the handle
    /// after calling `destroy_wait`.
    pub fn destroy_wait(self) {
        // Consume the handle so no more Rust-side references can exist while we
        // wait for callbacks to drain and then run backend cleanup exactly once.
        let deadline = Instant::now() + Duration::from_millis(self.shutdown_timeout_ms as u64);
        let mut state = self.runtime.lock().unwrap_or_else(|e| e.into_inner());

        if state.lifecycle == Lifecycle::Running {
            state.lifecycle = Lifecycle::Stopping;
        }

        while state.active_callbacks > 0 {
            let now = Instant::now();
            if now >= deadline {
                break;
            }

            let wait_for = deadline.saturating_duration_since(now);
            let (new_state, _) = self
                .lifecycle_cv
                .wait_timeout(state, wait_for)
                .unwrap_or_else(|e| e.into_inner());
            state = new_state;
        }

        state.lifecycle = Lifecycle::Stopped;
        drop(state);

        self.backend.cleanup();
    }

    /// Updates the broker log sink used when `log_to_broker` is enabled.
    #[cfg(test)]
    pub fn set_log_callback(
        &self,
        callback: ffi::rust_auth_log_callback_fn,
        userdata: *mut c_void,
    ) {
        self.logger.set_log_callback(callback, userdata);
    }

    /// Emits a formatted log message to the configured broker and/or stderr sinks.
    pub fn log_message(
        &self,
        level: ffi::rust_auth_log_level,
        component: *const c_char,
        message: *const c_char,
    ) {
        self.logger.log_message(level, component, message);
    }

    /// Authorizes a username/password request, consulting the auth-user cache when enabled.
    pub fn auth_user(
        &self,
        request: &ffi::rust_auth_auth_user_request,
    ) -> ffi::rust_auth_auth_result {
        let state = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        if state.lifecycle != Lifecycle::Running {
            return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
        }
        drop(state);

        // Cache hits avoid backend work entirely; misses only cache non-error
        // outcomes so transient backend failures do not get amplified.
        if self.cache_enabled && self.auth_cache_seconds > 0 {
            let cache_key = make_auth_user_cache_map_key(request);
            if let Some(result) = self.cache.get(CacheBucket::AuthUser, &cache_key) {
                return result;
            }

            let result = self.backend.auth_user(request);
            if result == ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR {
                self.cache.remove(CacheBucket::AuthUser, &cache_key);
            } else {
                self.cache.put(CacheBucket::AuthUser, &cache_key, result);
            }
            return result;
        }

        self.backend.auth_user(request)
    }

    /// Authorizes an ACL request, consulting the ACL cache when enabled.
    pub fn auth_acl(
        &self,
        request: &ffi::rust_auth_auth_acl_request,
    ) -> ffi::rust_auth_auth_result {
        let state = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        if state.lifecycle != Lifecycle::Running {
            return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
        }
        drop(state);

        // Topic is the one ACL field the backends require unconditionally.
        if request.topic.is_null() {
            return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
        }

        if self.cache_enabled && self.acl_cache_seconds > 0 {
            let cache_key = make_auth_acl_cache_map_key(request);
            if let Some(result) = self.cache.get(CacheBucket::AuthAcl, &cache_key) {
                return result;
            }

            let result = self.backend.auth_acl(request);
            if result == ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR {
                self.cache.remove(CacheBucket::AuthAcl, &cache_key);
            } else {
                self.cache.put(CacheBucket::AuthAcl, &cache_key, result);
            }
            return result;
        }

        self.backend.auth_acl(request)
    }
}

#[cfg(test)]
fn append_cache_key_field(key: &mut String, value: &str) {
    // Prefix each field with its length so concatenation remains reversible.
    key.push_str(&value.len().to_string());
    key.push(':');
    key.push_str(value);
}

fn update_cache_key_hasher(hasher: &mut Sha256, value: &[u8]) {
    // Reuse the same length-prefixed framing as the readable test helpers so the
    // hashed production key is collision-resistant across concatenated fields.
    let len_prefix = value.len().to_string();
    hasher.update(len_prefix.as_bytes());
    hasher.update(b":");
    hasher.update(value);
}

#[cfg(test)]
fn make_auth_user_cache_key(request: &ffi::rust_auth_auth_user_request) -> String {
    let mut key = String::with_capacity(64);

    let username = ffi::c_string_or_empty(request.username);
    let password = ffi::c_string_or_empty(request.password);
    let client_id = ffi::c_string_or_empty(request.client_id);
    // Hash the password before key assembly so the preimage never appears in the
    // serialized cache key that may live briefly in logs or diagnostics.
    let password_hash = sha256_hex(&password);

    append_cache_key_field(&mut key, &username);
    append_cache_key_field(&mut key, &password_hash);
    append_cache_key_field(&mut key, &client_id);

    key
}

fn make_auth_user_cache_map_key(request: &ffi::rust_auth_auth_user_request) -> String {
    let username = ffi::c_string_lossy_or_empty(request.username);
    let client_id = ffi::c_string_lossy_or_empty(request.client_id);
    let password = ffi::c_bytes_or_empty(request.password);
    // Hash the password before final key derivation so the preimage never enters
    // the in-memory cache map.
    let password_hash = sha256_hex_bytes(password);
    let mut hasher = Sha256::new();

    update_cache_key_hasher(&mut hasher, username.as_bytes());
    update_cache_key_hasher(&mut hasher, password_hash.as_bytes());
    update_cache_key_hasher(&mut hasher, client_id.as_bytes());

    hex_encode(hasher.finalize())
}

#[cfg(test)]
fn make_auth_acl_cache_key(request: &ffi::rust_auth_auth_acl_request) -> String {
    let mut key = String::with_capacity(64);

    let username = ffi::c_string_or_empty(request.username);
    let client_id = ffi::c_string_or_empty(request.client_id);
    let topic = ffi::c_string_or_empty(request.topic);
    let access = request.access.to_string();

    append_cache_key_field(&mut key, &username);
    append_cache_key_field(&mut key, &client_id);
    append_cache_key_field(&mut key, &topic);
    append_cache_key_field(&mut key, &access);

    key
}

fn make_auth_acl_cache_map_key(request: &ffi::rust_auth_auth_acl_request) -> String {
    let username = ffi::c_string_lossy_or_empty(request.username);
    let client_id = ffi::c_string_lossy_or_empty(request.client_id);
    let topic = ffi::c_string_lossy_or_empty(request.topic);
    let access = request.access.to_string();
    let mut hasher = Sha256::new();

    update_cache_key_hasher(&mut hasher, username.as_bytes());
    update_cache_key_hasher(&mut hasher, client_id.as_bytes());
    update_cache_key_hasher(&mut hasher, topic.as_bytes());
    update_cache_key_hasher(&mut hasher, access.as_bytes());

    hex_encode(hasher.finalize())
}

#[cfg(test)]
fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex_encode(hasher.finalize())
}

fn sha256_hex_bytes(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex_encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    #[derive(Default)]
    struct MockCounts {
        auth_user: AtomicUsize,
        auth_acl: AtomicUsize,
        cleanup: AtomicUsize,
    }

    struct MockBackend {
        counts: Arc<MockCounts>,
        auth_user_result: ffi::rust_auth_auth_result,
        auth_acl_result: ffi::rust_auth_auth_result,
    }

    impl Backend for MockBackend {
        fn auth_user(
            &self,
            _request: &ffi::rust_auth_auth_user_request,
        ) -> ffi::rust_auth_auth_result {
            self.counts.auth_user.fetch_add(1, Ordering::SeqCst);
            self.auth_user_result
        }

        fn auth_acl(
            &self,
            _request: &ffi::rust_auth_auth_acl_request,
        ) -> ffi::rust_auth_auth_result {
            self.counts.auth_acl.fetch_add(1, Ordering::SeqCst);
            self.auth_acl_result
        }

        fn cleanup(&self) {
            self.counts.cleanup.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn make_core(
        auth_user_result: ffi::rust_auth_auth_result,
        auth_acl_result: ffi::rust_auth_auth_result,
        cache_enabled: bool,
        cache_refresh: bool,
    ) -> (RustAuthCoreHandle, Arc<MockCounts>) {
        let counts = Arc::new(MockCounts::default());
        let backend = Box::new(MockBackend {
            counts: Arc::clone(&counts),
            auth_user_result,
            auth_acl_result,
        });
        let core = RustAuthCoreHandle::from_backend_for_tests(
            backend,
            cache_enabled,
            cache_refresh,
            30,
            30,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_DEBUG,
            false,
        );
        (core, counts)
    }

    fn make_core_with_ttl(
        auth_user_result: ffi::rust_auth_auth_result,
        auth_acl_result: ffi::rust_auth_auth_result,
        cache_enabled: bool,
        cache_refresh: bool,
        auth_cache_seconds: i32,
        acl_cache_seconds: i32,
    ) -> (RustAuthCoreHandle, Arc<MockCounts>) {
        let counts = Arc::new(MockCounts::default());
        let backend = Box::new(MockBackend {
            counts: Arc::clone(&counts),
            auth_user_result,
            auth_acl_result,
        });
        let core = RustAuthCoreHandle::from_backend_for_tests(
            backend,
            cache_enabled,
            cache_refresh,
            auth_cache_seconds,
            acl_cache_seconds,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_DEBUG,
            false,
        );
        (core, counts)
    }

    fn make_auth_user_request() -> (CString, CString, CString, ffi::rust_auth_auth_user_request) {
        let username = CString::new("alice").expect("cstring");
        let password = CString::new("secret").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let request = ffi::rust_auth_auth_user_request {
            username: username.as_ptr(),
            password: password.as_ptr(),
            client_id: client_id.as_ptr(),
        };
        (username, password, client_id, request)
    }

    fn make_auth_acl_request() -> (CString, CString, CString, ffi::rust_auth_auth_acl_request) {
        let username = CString::new("alice").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let topic = CString::new("topic/1").expect("cstring");
        let request = ffi::rust_auth_auth_acl_request {
            username: username.as_ptr(),
            client_id: client_id.as_ptr(),
            topic: topic.as_ptr(),
            access: 2,
        };
        (username, client_id, topic, request)
    }

    extern "C" fn record_log_callback(level: c_int, message: *const c_char, userdata: *mut c_void) {
        // SAFETY: Tests pass a valid pointer to a live `Mutex<Vec<...>>` for the
        // duration of the callback.
        let sink = unsafe { &*(userdata as *const Mutex<Vec<(c_int, String)>>) };
        let text = ffi::c_string_or_empty(message);
        sink.lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((level, text));
    }

    extern "C" fn record_prefixed_log_callback_a(
        level: c_int,
        message: *const c_char,
        userdata: *mut c_void,
    ) {
        record_prefixed_log_callback("a", level, message, userdata);
    }

    extern "C" fn record_prefixed_log_callback_b(
        level: c_int,
        message: *const c_char,
        userdata: *mut c_void,
    ) {
        record_prefixed_log_callback("b", level, message, userdata);
    }

    fn record_prefixed_log_callback(
        prefix: &str,
        level: c_int,
        message: *const c_char,
        userdata: *mut c_void,
    ) {
        // SAFETY: Tests pass a valid pointer to a live `Mutex<Vec<...>>` for the
        // duration of the callback.
        let sink = unsafe { &*(userdata as *const Mutex<Vec<(c_int, String)>>) };
        let text = format!("{prefix}:{}", ffi::c_string_or_empty(message));
        sink.lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((level, text));
    }

    #[test]
    fn auth_user_cache_key_does_not_contain_raw_password() {
        let username = CString::new("alice").expect("cstring");
        let password = CString::new("super-secret").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");

        let request = ffi::rust_auth_auth_user_request {
            username: username.as_ptr(),
            password: password.as_ptr(),
            client_id: client_id.as_ptr(),
        };

        let key = make_auth_user_cache_map_key(&request);
        assert!(!key.contains("super-secret"));
        assert_eq!(key.len(), 64);
    }

    #[test]
    fn auth_user_cache_key_distinguishes_non_utf8_password_bytes() {
        let username = CString::new("alice").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let password_a = b"secret\xff\0";
        let password_b = b"secret\xfe\0";

        let request_a = ffi::rust_auth_auth_user_request {
            username: username.as_ptr(),
            password: password_a.as_ptr() as *const c_char,
            client_id: client_id.as_ptr(),
        };
        let request_b = ffi::rust_auth_auth_user_request {
            username: username.as_ptr(),
            password: password_b.as_ptr() as *const c_char,
            client_id: client_id.as_ptr(),
        };

        assert_ne!(
            make_auth_user_cache_map_key(&request_a),
            make_auth_user_cache_map_key(&request_b)
        );
    }

    #[test]
    fn auth_acl_cache_map_key_is_stable() {
        let username = CString::new("user").expect("cstring");
        let client_id = CString::new("client").expect("cstring");
        let topic = CString::new("a/b").expect("cstring");

        let request = ffi::rust_auth_auth_acl_request {
            username: username.as_ptr(),
            client_id: client_id.as_ptr(),
            topic: topic.as_ptr(),
            access: 2,
        };

        assert_eq!(
            make_auth_acl_cache_map_key(&request),
            make_auth_acl_cache_map_key(&request)
        );
    }

    #[test]
    fn auth_user_cache_map_key_matches_legacy_serialized_shape_hash() {
        let (_username, _password, _client_id, request) = make_auth_user_request();

        assert_eq!(
            make_auth_user_cache_map_key(&request),
            sha256_hex(&make_auth_user_cache_key(&request))
        );
    }

    #[test]
    fn auth_acl_cache_map_key_matches_legacy_serialized_shape_hash() {
        let (_username, _client_id, _topic, request) = make_auth_acl_request();

        assert_eq!(
            make_auth_acl_cache_map_key(&request),
            sha256_hex(&make_auth_acl_cache_key(&request))
        );
    }

    #[test]
    fn auth_user_uses_cache_for_successful_results() {
        let (core, counts) = make_core(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            true,
            false,
        );
        let (_username, _password, _client_id, request) = make_auth_user_request();

        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(counts.auth_user.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn auth_user_does_not_cache_error_results() {
        let (core, counts) = make_core(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            true,
            false,
        );
        let (_username, _password, _client_id, request) = make_auth_user_request();

        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
        );
        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
        );
        assert_eq!(counts.auth_user.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn auth_user_refresh_updates_cache_expiry() {
        let (core, counts) = make_core_with_ttl(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            true,
            true,
            1,
            30,
        );
        let (_username, _password, _client_id, request) = make_auth_user_request();

        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );

        thread::sleep(Duration::from_millis(600));

        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        thread::sleep(Duration::from_millis(600));

        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(counts.auth_user.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn auth_user_without_refresh_expires_on_original_schedule() {
        let (core, counts) = make_core_with_ttl(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            true,
            false,
            1,
            30,
        );
        let (_username, _password, _client_id, request) = make_auth_user_request();

        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );

        thread::sleep(Duration::from_millis(600));
        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );

        thread::sleep(Duration::from_millis(600));
        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(counts.auth_user.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn auth_user_cache_seconds_zero_bypasses_cache() {
        let (core, counts) = make_core_with_ttl(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            true,
            true,
            0,
            30,
        );
        let (_username, _password, _client_id, request) = make_auth_user_request();

        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );

        assert_eq!(counts.auth_user.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn auth_acl_rejects_null_topic_without_calling_backend() {
        let (core, counts) = make_core(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            true,
            false,
        );
        let username = CString::new("alice").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let request = ffi::rust_auth_auth_acl_request {
            username: username.as_ptr(),
            client_id: client_id.as_ptr(),
            topic: std::ptr::null(),
            access: 2,
        };

        assert_eq!(
            core.auth_acl(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
        );
        assert_eq!(counts.auth_acl.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn begin_shutdown_blocks_new_callbacks() {
        let (core, _counts) = make_core(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            false,
            false,
        );

        assert!(core.enter_callback());
        core.begin_shutdown();
        assert!(!core.enter_callback());
        core.leave_callback();
    }

    #[test]
    fn destroy_wait_runs_backend_cleanup() {
        let (core, counts) = make_core(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            false,
            false,
        );

        core.destroy_wait();

        assert_eq!(counts.cleanup.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn log_message_sanitizes_embedded_nuls_before_callback() {
        let backend = Box::new(MockBackend {
            counts: Arc::new(MockCounts::default()),
            auth_user_result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            auth_acl_result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
        });
        let core = RustAuthCoreHandle::from_backend_for_tests(
            backend,
            false,
            false,
            30,
            30,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_DEBUG,
            true,
        );
        let sink = Mutex::new(Vec::<(c_int, String)>::new());
        let component = [b'a' as c_char, 0, b'b' as c_char, 0];
        let message = [b'h' as c_char, b'i' as c_char, 0, b'x' as c_char, 0];

        core.set_log_callback(Some(record_log_callback), &sink as *const _ as *mut c_void);
        core.log_message(
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_INFO,
            component.as_ptr(),
            message.as_ptr(),
        );

        let entries = sink.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, ffi::MOSQ_LOG_INFO);
        assert_eq!(entries[0].1, "[a] hi");
    }

    #[test]
    fn set_log_callback_keeps_callback_and_userdata_paired() {
        let backend = Box::new(MockBackend {
            counts: Arc::new(MockCounts::default()),
            auth_user_result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            auth_acl_result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
        });
        let core = RustAuthCoreHandle::from_backend_for_tests(
            backend,
            false,
            false,
            30,
            30,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_DEBUG,
            true,
        );
        let sink_a = Mutex::new(Vec::<(c_int, String)>::new());
        let sink_b = Mutex::new(Vec::<(c_int, String)>::new());
        let component = CString::new("core").expect("cstring");
        let message = CString::new("paired").expect("cstring");

        core.set_log_callback(
            Some(record_prefixed_log_callback_a),
            &sink_a as *const _ as *mut c_void,
        );
        core.set_log_callback(
            Some(record_prefixed_log_callback_b),
            &sink_b as *const _ as *mut c_void,
        );
        core.log_message(
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_INFO,
            component.as_ptr(),
            message.as_ptr(),
        );

        let entries_a = sink_a.lock().unwrap_or_else(|e| e.into_inner());
        let entries_b = sink_b.lock().unwrap_or_else(|e| e.into_inner());
        assert!(entries_a.is_empty());
        assert_eq!(entries_b.len(), 1);
        assert_eq!(entries_b[0].0, ffi::MOSQ_LOG_INFO);
        assert_eq!(entries_b[0].1, "b:[core] paired");
    }

    #[test]
    fn auth_acl_uses_cache_for_successful_results() {
        let (core, counts) = make_core(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            true,
            false,
        );
        let (_username, _client_id, _topic, request) = make_auth_acl_request();

        assert_eq!(
            core.auth_acl(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(
            core.auth_acl(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(counts.auth_acl.load(Ordering::SeqCst), 1);
    }
}
