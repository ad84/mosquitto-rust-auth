//! Runtime coordinator for lifecycle, logging, and caching.
//!
//! Backends only answer auth questions. The core owns the broker-facing state:
//! callback admission during shutdown, result caching, log forwarding, and the
//! opaque handle passed over the C ABI.

use std::collections::HashMap;
use std::ffi::CString;
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hex::encode as hex_encode;
use libc::{c_char, c_int, c_void};
use rand::Rng;
use sha2::{Digest, Sha256};

use crate::backend::{self, Backend};
use crate::config::RustAuthConfig;
use crate::ffi;

const MAX_CACHE_ENTRIES: usize = 65_536;

// The core owns all cross-cutting behavior shared by every backend: callback
// lifetime tracking, shutdown coordination, logging, and auth result caching.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Lifecycle {
    Running,
    Stopping,
    Stopped,
}

// Tracks whether new callbacks may enter and how many are currently active so
// destroy can wait for in-flight work to drain.
struct RuntimeState {
    lifecycle: Lifecycle,
    active_callbacks: i32,
}

// Broker logging is optional and can be reconfigured after startup, so the
// callback pointer and userdata live behind a mutex.
struct LogSink {
    callback: ffi::rust_auth_log_callback_fn,
    userdata: *mut c_void,
}

// SAFETY: `userdata` is an opaque pointer owned by the C shim, and this struct
// only moves/copies the pointer value while callback invocation remains
// synchronized through `log_sink: Mutex<LogSink>`.
unsafe impl Send for LogSink {}
unsafe impl Sync for LogSink {}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum CacheBucket {
    AuthUser,
    AuthAcl,
}

#[derive(Copy, Clone, Debug)]
struct CacheEntry {
    result: ffi::rust_auth_auth_result,
    expires_at: Instant,
}

// Auth-user and ACL caches are kept separate to avoid cross-contaminating keys
// that happen to hash to the same text but represent different request shapes.
struct CacheState {
    auth_user_cache: HashMap<String, CacheEntry>,
    auth_acl_cache: HashMap<String, CacheEntry>,
}

#[derive(Default)]
struct JanitorState {
    shutdown: bool,
}

struct JanitorControl {
    state: Mutex<JanitorState>,
    wake: Condvar,
}

// This is the single object referenced through the opaque C handle.
pub struct RustAuthCoreHandle {
    runtime: Mutex<RuntimeState>,
    lifecycle_cv: Condvar,
    shutdown_timeout_ms: i32,
    cache_enabled: bool,
    cache_refresh: bool,
    auth_cache_seconds: i32,
    acl_cache_seconds: i32,
    auth_jitter_seconds: i32,
    acl_jitter_seconds: i32,
    cache_state: Arc<RwLock<CacheState>>,
    janitor_control: Arc<JanitorControl>,
    janitor_handle: Option<JoinHandle<()>>,
    log_level: ffi::rust_auth_log_level,
    log_to_broker: bool,
    log_to_stderr: bool,
    log_sink: Mutex<LogSink>,
    backend: Box<dyn Backend>,
}

impl RustAuthCoreHandle {
    /// Creates the runtime core from the startup configuration supplied by the shim.
    pub fn new(config: &ffi::rust_auth_core_config) -> Result<Self, c_int> {
        // Option parsing and backend construction happen once so callback paths can
        // assume validated configuration and owned strings.
        let parsed_config = RustAuthConfig::from_ffi(config)?;
        let backend = backend::create_backend(&parsed_config)?;

        let auth_cache_seconds = parsed_config.auth_cache_seconds.max(0);
        let acl_cache_seconds = parsed_config.acl_cache_seconds.max(0);
        let auth_jitter_seconds = parsed_config
            .auth_jitter_seconds
            .clamp(0, auth_cache_seconds);
        let acl_jitter_seconds = parsed_config.acl_jitter_seconds.clamp(0, acl_cache_seconds);
        let sweep_minutes = parsed_config.cache_sweep_minutes.clamp(5, 120) as u64;

        let mut cache_state = CacheState {
            auth_user_cache: HashMap::new(),
            auth_acl_cache: HashMap::new(),
        };

        // `cache_reset` exists for parity with the original plugin. On a fresh
        // handle it is effectively a no-op, but keeping the branch documents the contract.
        if parsed_config.cache_reset {
            cache_state.auth_user_cache.clear();
            cache_state.auth_acl_cache.clear();
        }

        let cache_state = Arc::new(RwLock::new(cache_state));
        let janitor_control = Arc::new(JanitorControl {
            state: Mutex::new(JanitorState::default()),
            wake: Condvar::new(),
        });
        let cache_sweep_interval = Duration::from_secs(sweep_minutes * 60);
        let janitor_handle = if parsed_config.cache_enabled {
            Some(Self::spawn_janitor(
                Arc::clone(&cache_state),
                cache_sweep_interval,
                Arc::clone(&janitor_control),
            ))
        } else {
            None
        };

        Ok(Self {
            runtime: Mutex::new(RuntimeState {
                lifecycle: Lifecycle::Running,
                active_callbacks: 0,
            }),
            lifecycle_cv: Condvar::new(),
            shutdown_timeout_ms: parsed_config.shutdown_timeout_ms.max(1),
            cache_enabled: parsed_config.cache_enabled,
            cache_refresh: parsed_config.cache_refresh,
            auth_cache_seconds,
            acl_cache_seconds,
            auth_jitter_seconds,
            acl_jitter_seconds,
            cache_state,
            janitor_control,
            janitor_handle,
            log_level: parsed_config.log_level,
            log_to_broker: parsed_config.log_to_broker,
            log_to_stderr: parsed_config.log_to_stderr,
            log_sink: Mutex::new(LogSink {
                callback: config.log_callback,
                userdata: config.log_callback_userdata,
            }),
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
        Self::from_backend_for_tests_with_janitor(
            backend,
            cache_enabled,
            cache_refresh,
            auth_cache_seconds,
            acl_cache_seconds,
            log_level,
            log_to_broker,
            Duration::from_secs(60),
            1,
            false,
        )
    }

    #[cfg(test)]
    pub(crate) fn from_backend_for_tests_with_janitor(
        backend: Box<dyn Backend>,
        cache_enabled: bool,
        cache_refresh: bool,
        auth_cache_seconds: i32,
        acl_cache_seconds: i32,
        log_level: ffi::rust_auth_log_level,
        log_to_broker: bool,
        cache_sweep_interval: Duration,
        shutdown_timeout_ms: i32,
        janitor_enabled: bool,
    ) -> Self {
        let cache_state = Arc::new(RwLock::new(CacheState {
            auth_user_cache: HashMap::new(),
            auth_acl_cache: HashMap::new(),
        }));
        let janitor_control = Arc::new(JanitorControl {
            state: Mutex::new(JanitorState::default()),
            wake: Condvar::new(),
        });
        let janitor_handle = if janitor_enabled && cache_enabled {
            Some(Self::spawn_janitor(
                Arc::clone(&cache_state),
                cache_sweep_interval,
                Arc::clone(&janitor_control),
            ))
        } else {
            None
        };

        Self {
            runtime: Mutex::new(RuntimeState {
                lifecycle: Lifecycle::Running,
                active_callbacks: 0,
            }),
            lifecycle_cv: Condvar::new(),
            shutdown_timeout_ms: shutdown_timeout_ms.max(1),
            cache_enabled,
            cache_refresh,
            auth_cache_seconds,
            acl_cache_seconds,
            auth_jitter_seconds: 0,
            acl_jitter_seconds: 0,
            cache_state,
            janitor_control,
            janitor_handle,
            log_level,
            log_to_broker,
            log_to_stderr: false,
            log_sink: Mutex::new(LogSink {
                callback: None,
                userdata: std::ptr::null_mut(),
            }),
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

        drop(state);
        self.signal_janitor_shutdown();
    }

    /// Waits for active callbacks to drain, then runs backend cleanup exactly once.
    pub fn destroy_wait(mut self) {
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

        self.signal_janitor_shutdown();
        if let Some(handle) = self.janitor_handle.take() {
            let _ = handle.join();
        }

        self.backend.cleanup();
    }

    fn signal_janitor_shutdown(&self) {
        let mut state = self
            .janitor_control
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.shutdown = true;
        self.janitor_control.wake.notify_all();
    }

    fn spawn_janitor(
        cache_state: Arc<RwLock<CacheState>>,
        cache_sweep_interval: Duration,
        janitor_control: Arc<JanitorControl>,
    ) -> JoinHandle<()> {
        thread::spawn(move || loop {
            let mut state = janitor_control
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state.shutdown {
                break;
            }

            let (new_state, wait_result) = janitor_control
                .wake
                .wait_timeout(state, cache_sweep_interval)
                .unwrap_or_else(|e| e.into_inner());
            state = new_state;

            if state.shutdown {
                break;
            }

            if !wait_result.timed_out() {
                continue;
            }

            drop(state);

            let now = Instant::now();
            let mut cache_state = cache_state.write().unwrap_or_else(|e| e.into_inner());
            cache_state
                .auth_user_cache
                .retain(|_, entry| entry.expires_at > now);
            cache_state
                .auth_acl_cache
                .retain(|_, entry| entry.expires_at > now);
        })
    }

    /// Updates the broker log sink used when `log_to_broker` is enabled.
    pub fn set_log_callback(
        &self,
        callback: ffi::rust_auth_log_callback_fn,
        userdata: *mut c_void,
    ) {
        let mut sink = self.log_sink.lock().unwrap_or_else(|e| e.into_inner());
        sink.callback = callback;
        sink.userdata = userdata;
    }

    fn level_enabled(&self, level: ffi::rust_auth_log_level) -> bool {
        level <= self.log_level
    }

    fn map_broker_log_level(level: ffi::rust_auth_log_level) -> c_int {
        match level {
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_ERROR => ffi::MOSQ_LOG_ERR,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_WARNING => ffi::MOSQ_LOG_WARNING,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_INFO => ffi::MOSQ_LOG_INFO,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_DEBUG => ffi::MOSQ_LOG_DEBUG,
        }
    }

    /// Emits a formatted log message to the configured broker and/or stderr sinks.
    pub fn log_message(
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
            (sink.callback, sink.userdata)
        };

        if self.log_to_broker {
            if let Some(cb) = callback {
                if let Ok(c_line) = CString::new(line.clone()) {
                    // SAFETY: Callback pointer is supplied by the C shim, and message pointer
                    // remains valid for the duration of this call.
                    unsafe {
                        cb(Self::map_broker_log_level(level), c_line.as_ptr(), userdata);
                    }
                }
            }
        }

        if self.log_to_stderr {
            eprintln!("{}", line);
        }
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
        if self.cache_enabled {
            let cache_key = make_auth_user_cache_map_key(request);
            if let Some(result) = self.cache_lookup(
                CacheBucket::AuthUser,
                &cache_key,
                self.auth_cache_seconds,
                self.auth_jitter_seconds,
            ) {
                return result;
            }

            let result = self.backend.auth_user(request);
            self.cache_store_result(
                CacheBucket::AuthUser,
                &cache_key,
                self.auth_cache_seconds,
                self.auth_jitter_seconds,
                result,
            );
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

        if self.cache_enabled {
            let cache_key = make_auth_acl_cache_map_key(request);
            if let Some(result) = self.cache_lookup(
                CacheBucket::AuthAcl,
                &cache_key,
                self.acl_cache_seconds,
                self.acl_jitter_seconds,
            ) {
                return result;
            }

            let result = self.backend.auth_acl(request);
            self.cache_store_result(
                CacheBucket::AuthAcl,
                &cache_key,
                self.acl_cache_seconds,
                self.acl_jitter_seconds,
                result,
            );
            return result;
        }

        self.backend.auth_acl(request)
    }

    fn cache_lookup(
        &self,
        bucket: CacheBucket,
        key: &str,
        expiration_seconds: i32,
        jitter_seconds: i32,
    ) -> Option<ffi::rust_auth_auth_result> {
        let now = Instant::now();

        if self.cache_refresh {
            let mut state = self.cache_state.write().unwrap_or_else(|e| e.into_inner());
            let cache = match bucket {
                CacheBucket::AuthUser => &mut state.auth_user_cache,
                CacheBucket::AuthAcl => &mut state.auth_acl_cache,
            };

            let entry = cache.get_mut(key)?;
            if entry.expires_at <= now {
                cache.remove(key);
                return None;
            }

            // Refresh-on-hit reproduces the original plugin's sliding-expiry behavior.
            entry.expires_at =
                now + self.expiration_with_jitter(expiration_seconds, jitter_seconds);
            return Some(entry.result);
        }

        let state = self.cache_state.read().unwrap_or_else(|e| e.into_inner());
        let cache = match bucket {
            CacheBucket::AuthUser => &state.auth_user_cache,
            CacheBucket::AuthAcl => &state.auth_acl_cache,
        };

        let entry = cache.get(key)?;
        if entry.expires_at <= now {
            return None;
        }

        Some(entry.result)
    }

    fn cache_store_result(
        &self,
        bucket: CacheBucket,
        key: &str,
        expiration_seconds: i32,
        jitter_seconds: i32,
        result: ffi::rust_auth_auth_result,
    ) {
        let now = Instant::now();

        let mut state = self.cache_state.write().unwrap_or_else(|e| e.into_inner());

        let cache = match bucket {
            CacheBucket::AuthUser => &mut state.auth_user_cache,
            CacheBucket::AuthAcl => &mut state.auth_acl_cache,
        };

        // Errors and disabled-expiry entries are never cached.
        if result == ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
            || expiration_seconds <= 0
        {
            cache.remove(key);
            return;
        }

        // Avoid unbounded growth under attack or broad-cardinality credential churn.
        if !cache.contains_key(key) && cache.len() >= MAX_CACHE_ENTRIES {
            return;
        }

        cache.insert(
            key.to_string(),
            CacheEntry {
                result,
                expires_at: now + self.expiration_with_jitter(expiration_seconds, jitter_seconds),
            },
        );
    }

    fn expiration_with_jitter(&self, expiration_seconds: i32, jitter_seconds: i32) -> Duration {
        // Jitter spreads simultaneous expirations so many cache entries do not all
        // stampede the backend at the same second.
        if expiration_seconds <= 0 {
            return Duration::from_millis(0);
        }

        if jitter_seconds <= 0 {
            return Duration::from_secs(expiration_seconds as u64);
        }

        let mut rng = rand::thread_rng();
        let offset: i32 = rng.gen_range(-jitter_seconds..=jitter_seconds);
        let adjusted_seconds = (expiration_seconds + offset).max(0);
        Duration::from_secs(adjusted_seconds as u64)
    }
}

#[cfg(test)]
fn append_cache_key_field(key: &mut String, value: &str) {
    // Prefix each field with its length so concatenation remains reversible.
    key.push_str(&value.len().to_string());
    key.push(':');
    key.push_str(value);
}

fn update_cache_key_hasher(hasher: &mut Sha256, value: &str) {
    // Reuse the same length-prefixed framing as the readable test helpers so the
    // hashed production key is collision-resistant across concatenated fields.
    let len_prefix = value.len().to_string();
    hasher.update(len_prefix.as_bytes());
    hasher.update(b":");
    hasher.update(value.as_bytes());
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
    let password = ffi::c_string_lossy_or_empty(request.password);
    let client_id = ffi::c_string_lossy_or_empty(request.client_id);
    // Hash the password before final key derivation so the preimage never enters
    // the in-memory cache map.
    let password_hash = sha256_hex(password.as_ref());
    let mut hasher = Sha256::new();

    update_cache_key_hasher(&mut hasher, username.as_ref());
    update_cache_key_hasher(&mut hasher, &password_hash);
    update_cache_key_hasher(&mut hasher, client_id.as_ref());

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

    update_cache_key_hasher(&mut hasher, username.as_ref());
    update_cache_key_hasher(&mut hasher, client_id.as_ref());
    update_cache_key_hasher(&mut hasher, topic.as_ref());
    update_cache_key_hasher(&mut hasher, &access);

    hex_encode(hasher.finalize())
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex_encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;
    use std::ffi::CString;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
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

    fn make_core_with_janitor(
        auth_user_result: ffi::rust_auth_auth_result,
        auth_acl_result: ffi::rust_auth_auth_result,
        cache_enabled: bool,
        cache_refresh: bool,
        cache_sweep_interval: Duration,
    ) -> (RustAuthCoreHandle, Arc<MockCounts>) {
        let counts = Arc::new(MockCounts::default());
        let backend = Box::new(MockBackend {
            counts: Arc::clone(&counts),
            auth_user_result,
            auth_acl_result,
        });
        let core = RustAuthCoreHandle::from_backend_for_tests_with_janitor(
            backend,
            cache_enabled,
            cache_refresh,
            30,
            30,
            ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_DEBUG,
            false,
            cache_sweep_interval,
            1_000,
            true,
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

    unsafe extern "C" fn record_log_callback(
        level: c_int,
        message: *const c_char,
        userdata: *mut c_void,
    ) {
        let sink = &*(userdata as *const Mutex<Vec<(c_int, String)>>);
        let text = unsafe { CStr::from_ptr(message) }
            .to_string_lossy()
            .into_owned();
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
        let (core, _counts) = make_core(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            true,
            true,
        );
        let (_username, _password, _client_id, request) = make_auth_user_request();

        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        let key = make_auth_user_cache_map_key(&request);
        let original_expiry = {
            let state = core.cache_state.read().unwrap_or_else(|e| e.into_inner());
            state
                .auth_user_cache
                .get(&key)
                .expect("cache entry")
                .expires_at
        };

        {
            let mut state = core.cache_state.write().unwrap_or_else(|e| e.into_inner());
            state
                .auth_user_cache
                .get_mut(&key)
                .expect("cache entry")
                .expires_at = Instant::now();
        }

        assert_eq!(
            core.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        let refreshed_expiry = {
            let state = core.cache_state.read().unwrap_or_else(|e| e.into_inner());
            state
                .auth_user_cache
                .get(&key)
                .expect("cache entry")
                .expires_at
        };

        assert!(refreshed_expiry > original_expiry);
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
    fn janitor_removes_expired_entries_after_interval() {
        let (core, _counts) = make_core_with_janitor(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            true,
            false,
            Duration::from_millis(20),
        );

        {
            let mut state = core.cache_state.write().unwrap_or_else(|e| e.into_inner());
            state.auth_user_cache.insert(
                "expired-user".to_string(),
                CacheEntry {
                    result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
                    expires_at: Instant::now() - Duration::from_secs(1),
                },
            );
            state.auth_acl_cache.insert(
                "expired-acl".to_string(),
                CacheEntry {
                    result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
                    expires_at: Instant::now() - Duration::from_secs(1),
                },
            );
        }

        let deadline = Instant::now() + Duration::from_millis(500);
        let mut swept = false;
        while Instant::now() < deadline {
            {
                let state = core.cache_state.read().unwrap_or_else(|e| e.into_inner());
                if state.auth_user_cache.is_empty() && state.auth_acl_cache.is_empty() {
                    swept = true;
                    break;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }

        assert!(
            swept,
            "janitor did not remove expired entries within one interval"
        );
        core.destroy_wait();
    }

    #[test]
    fn janitor_exits_promptly_after_begin_shutdown() {
        let (core, _counts) = make_core_with_janitor(
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            true,
            false,
            Duration::from_secs(30),
        );

        let janitor = core
            .janitor_handle
            .as_ref()
            .expect("janitor thread should be running");
        assert!(!janitor.is_finished());

        core.begin_shutdown();

        let deadline = Instant::now() + Duration::from_millis(500);
        let mut stopped = false;
        while Instant::now() < deadline {
            if core
                .janitor_handle
                .as_ref()
                .expect("janitor thread should still be present")
                .is_finished()
            {
                stopped = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        assert!(
            stopped,
            "janitor did not exit promptly after begin_shutdown"
        );
        core.destroy_wait();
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
