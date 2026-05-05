//! Configuration parsing and validation for the Rust auth core.
//!
//! The C shim passes raw pointers and loosely validated option arrays. This
//! module converts that input into owned Rust values, applies defaults, and
//! rejects backend-specific misconfiguration before the core is constructed.
//!
//! # Go / TypeScript orientation
//!
//! In Go you'd return `(Config, error)` from a `ParseConfig` function.  In
//! TypeScript you'd return a `Config | Error` discriminated union or throw.
//! Rust uses `Result<T, E>`: `Ok(value)` on success and `Err(code)` on
//! failure.  The `?` operator (used extensively below) is shorthand for
//! "return `Err(...)` early if this sub-call failed", equivalent to Go's
//! `if err != nil { return err }` idiom.
//!
//! - `Option<T>` is the null-safety type: `Some(value)` or `None`.  It maps
//!   to TypeScript's `T | undefined` or Go's pointer-to-T (nil meaning absent).
//! - `HashMap<K, V>` is an unordered key-value map, equivalent to Go's
//!   `map[K]V` or TypeScript's `Map<K, V>` / `Record<string, V>`.

use std::collections::HashMap;

use libc::c_int;

use crate::ffi;

// The Rust port currently instantiates exactly one backend per core handle, even
// though the option syntax still comes from the original multi-backend plugin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackendKind {
    Files,
    Http,
    Jwt,
}

// Parsed, sanitized view of the raw FFI configuration. Once data reaches this
// struct, later code can assume string ownership and normalized bounds.
#[derive(Clone, Debug)]
pub struct RustAuthConfig {
    pub backend: BackendKind,
    pub broker_version: Option<String>,
    pub http_timeout_ms: i32,
    pub shutdown_timeout_ms: i32,
    pub auth_cache_seconds: i32,
    pub acl_cache_seconds: i32,
    pub auth_jitter_seconds: i32,
    pub acl_jitter_seconds: i32,
    pub cache_sweep_minutes: i32,
    pub cache_enabled: bool,
    pub cache_refresh: bool,
    pub cache_reset: bool,
    pub log_level: ffi::rust_auth_log_level,
    pub log_to_broker: bool,
    pub log_to_stderr: bool,
    pub options: HashMap<String, String>,
}

impl RustAuthConfig {
    /// Builds a validated Rust config snapshot from the raw C ABI struct.
    pub fn from_ffi(config: &ffi::rust_auth_core_config) -> Result<Self, c_int> {
        // Parse string options first so backend validation can reason over a
        // single map regardless of whether keys arrived prefixed or unprefixed.
        let options = parse_options(config.options, config.option_count)?;
        let backend = parse_backend(&options)?;
        validate_backend_options(backend, &options)?;

        Ok(Self {
            backend,
            broker_version: non_empty(ffi::c_string_or_empty(config.broker_version)),
            http_timeout_ms: sanitize_timeout(config.http_timeout_ms, 5000),
            shutdown_timeout_ms: sanitize_timeout(config.shutdown_timeout_ms, 1000),
            auth_cache_seconds: sanitize_non_negative(config.auth_cache_seconds, 30),
            acl_cache_seconds: sanitize_non_negative(config.acl_cache_seconds, 30),
            auth_jitter_seconds: sanitize_non_negative(config.auth_jitter_seconds, 0),
            acl_jitter_seconds: sanitize_non_negative(config.acl_jitter_seconds, 0),
            cache_sweep_minutes: sanitize_non_negative(config.cache_sweep_minutes, 30)
                .clamp(5, 120),
            cache_enabled: config.cache_enabled,
            cache_refresh: config.cache_refresh,
            cache_reset: config.cache_reset,
            log_level: config.log_level,
            log_to_broker: config.log_to_broker,
            log_to_stderr: config.log_to_stderr,
            options,
        })
    }

    // Most options still accept both raw keys and `rust_auth_`-prefixed keys for
    // compatibility with existing broker configurations.
    /// Returns a normalized option value, checking both legacy and prefixed keys.
    pub fn option(&self, key: &str) -> Option<&str> {
        self.options
            .get(key)
            .or_else(|| self.options.get(&format!("rust_auth_{key}")))
            .map(String::as_str)
    }
}

fn parse_options(
    options_ptr: *const ffi::mosquitto_opt,
    option_count: c_int,
) -> Result<HashMap<String, String>, c_int> {
    if option_count < 0 {
        return Err(ffi::MOSQ_ERR_INVAL);
    }

    if option_count == 0 {
        return Ok(HashMap::new());
    }

    if options_ptr.is_null() {
        return Err(ffi::MOSQ_ERR_INVAL);
    }

    let mut options = HashMap::with_capacity(option_count as usize);

    for i in 0..option_count {
        // Duplicate keys are allowed; later values win to match Mosquitto's last-option semantics.
        // SAFETY: `options_ptr` was validated as non-null above, `i` stays within
        // `0..option_count`, and each element is borrowed only for this loop iteration.
        let opt = unsafe { &*options_ptr.add(i as usize) };
        let key = ffi::c_string_or_empty(opt.key);
        if key.is_empty() {
            continue;
        }

        let value = ffi::c_string_or_empty(opt.value);
        options.insert(key, value);
    }

    Ok(options)
}

fn parse_backend(options: &HashMap<String, String>) -> Result<BackendKind, c_int> {
    // Keep the old comma-separated syntax but reject anything other than a
    // single concrete backend, which is what this implementation supports.
    let raw = options
        .get("backends")
        .map(String::as_str)
        .ok_or(ffi::MOSQ_ERR_INVAL)?;

    let backends: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();

    if backends.len() != 1 {
        return Err(ffi::MOSQ_ERR_INVAL);
    }

    match backends[0] {
        "files" => Ok(BackendKind::Files),
        "http" => Ok(BackendKind::Http),
        "jwt" | "jwt_remote" => Ok(BackendKind::Jwt),
        _ => Err(ffi::MOSQ_ERR_INVAL),
    }
}

fn validate_backend_options(
    backend: BackendKind,
    options: &HashMap<String, String>,
) -> Result<(), c_int> {
    // Validation stays intentionally strict so startup fails before any callback
    // path can observe a half-configured backend.
    let has = |key: &str| -> bool {
        options.get(key).is_some_and(|v| !v.is_empty())
            || options
                .get(&format!("rust_auth_{key}"))
                .is_some_and(|v| !v.is_empty())
    };

    match backend {
        BackendKind::Files => {
            if !has("files_password_path") && !has("files_acl_path") {
                return Err(ffi::MOSQ_ERR_INVAL);
            }
            if has("files_password_path") && !has("files_hasher") {
                return Err(ffi::MOSQ_ERR_INVAL);
            }
            Ok(())
        }
        BackendKind::Http => {
            if !has("http_host")
                || !has("http_port")
                || !has("http_getuser_uri")
                || !has("http_aclcheck_uri")
            {
                return Err(ffi::MOSQ_ERR_INVAL);
            }
            Ok(())
        }
        BackendKind::Jwt => {
            if !has("jwt_host")
                || !has("jwt_port")
                || !has("jwt_getuser_uri")
                || !has("jwt_aclcheck_uri")
            {
                return Err(ffi::MOSQ_ERR_INVAL);
            }

            let mode = options
                .get("jwt_mode")
                .or_else(|| options.get("rust_auth_jwt_mode"))
                .map(String::as_str)
                .unwrap_or("");
            if mode != "remote" {
                return Err(ffi::MOSQ_ERR_INVAL);
            }

            Ok(())
        }
    }
}

fn sanitize_timeout(value: i32, default_value: i32) -> i32 {
    // The broker options are user-controlled, so clamp them to a small, known-good range.
    if value <= 0 || value > 60000 {
        return default_value;
    }
    value
}

fn sanitize_non_negative(value: i32, default_value: i32) -> i32 {
    if value < 0 {
        return default_value;
    }
    value
}

fn non_empty(value: String) -> Option<String> {
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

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

    fn make_core_config<'a>(options: &'a [ffi::mosquitto_opt]) -> ffi::rust_auth_core_config {
        ffi::rust_auth_core_config {
            plugin_name: std::ptr::null(),
            plugin_api_version: 1,
            broker_version: std::ptr::null(),
            options: options.as_ptr(),
            option_count: options.len() as c_int,
            http_timeout_ms: -1,
            shutdown_timeout_ms: 70_000,
            auth_cache_seconds: -5,
            acl_cache_seconds: 12,
            auth_jitter_seconds: -1,
            acl_jitter_seconds: 4,
            cache_sweep_minutes: 999,
            cache_enabled: true,
            cache_refresh: false,
            cache_reset: false,
            log_level: ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_WARNING,
            log_to_broker: false,
            log_to_stderr: false,
            log_callback: None,
            log_callback_userdata: std::ptr::null_mut(),
        }
    }

    #[test]
    fn parse_options_rejects_negative_counts_and_null_pointer() {
        assert_eq!(
            parse_options(std::ptr::null(), -1),
            Err(ffi::MOSQ_ERR_INVAL)
        );
        assert_eq!(parse_options(std::ptr::null(), 1), Err(ffi::MOSQ_ERR_INVAL));
        assert_eq!(parse_options(std::ptr::null(), 0).unwrap(), HashMap::new());
    }

    #[test]
    fn parse_options_last_duplicate_wins() {
        let (_strings, options) = make_options(&[("backends", "http"), ("backends", "jwt")]);

        let parsed =
            parse_options(options.as_ptr(), options.len() as c_int).expect("parsed options");

        assert_eq!(parsed.get("backends").map(String::as_str), Some("jwt"));
    }

    #[test]
    fn option_prefers_direct_key_then_prefix_fallback() {
        let mut options = HashMap::new();
        options.insert("http_host".to_string(), "direct-host".to_string());
        options.insert(
            "rust_auth_http_host".to_string(),
            "prefixed-host".to_string(),
        );
        options.insert("rust_auth_http_port".to_string(), "5081".to_string());

        let config = RustAuthConfig {
            backend: BackendKind::Http,
            broker_version: None,
            http_timeout_ms: 5_000,
            shutdown_timeout_ms: 1_000,
            auth_cache_seconds: 30,
            acl_cache_seconds: 30,
            auth_jitter_seconds: 0,
            acl_jitter_seconds: 0,
            cache_sweep_minutes: 30,
            cache_enabled: false,
            cache_refresh: false,
            cache_reset: false,
            log_level: ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_INFO,
            log_to_broker: false,
            log_to_stderr: false,
            options,
        };

        assert_eq!(config.option("http_host"), Some("direct-host"));
        assert_eq!(config.option("http_port"), Some("5081"));
        assert_eq!(config.option("missing"), None);
    }

    #[test]
    fn from_ffi_sanitizes_bounds_and_accepts_prefixed_http_options() {
        let (strings, options) = make_options(&[
            ("backends", "http"),
            ("rust_auth_http_host", "backend"),
            ("rust_auth_http_port", "5081"),
            ("rust_auth_http_getuser_uri", "/user"),
            ("rust_auth_http_aclcheck_uri", "/acl"),
        ]);
        let broker_version = CString::new("2.1.0").expect("cstring");
        let mut config = make_core_config(&options);
        config.broker_version = broker_version.as_ptr();

        let parsed = RustAuthConfig::from_ffi(&config).expect("parsed config");

        assert_eq!(parsed.backend, BackendKind::Http);
        assert_eq!(parsed.broker_version.as_deref(), Some("2.1.0"));
        assert_eq!(parsed.http_timeout_ms, 5_000);
        assert_eq!(parsed.shutdown_timeout_ms, 1_000);
        assert_eq!(parsed.auth_cache_seconds, 30);
        assert_eq!(parsed.acl_cache_seconds, 12);
        assert_eq!(parsed.auth_jitter_seconds, 0);
        assert_eq!(parsed.acl_jitter_seconds, 4);
        assert_eq!(parsed.cache_sweep_minutes, 120);
        assert_eq!(parsed.option("http_host"), Some("backend"));
        drop(strings);
    }

    #[test]
    fn validate_backend_options_rejects_invalid_backend_shapes() {
        let mut files = HashMap::new();
        files.insert("backends".to_string(), "files".to_string());
        files.insert(
            "files_password_path".to_string(),
            "/tmp/passwords".to_string(),
        );
        assert_eq!(
            validate_backend_options(BackendKind::Files, &files),
            Err(ffi::MOSQ_ERR_INVAL)
        );

        let mut jwt = HashMap::new();
        jwt.insert("backends".to_string(), "jwt".to_string());
        jwt.insert("jwt_host".to_string(), "backend".to_string());
        jwt.insert("jwt_port".to_string(), "5081".to_string());
        jwt.insert("jwt_getuser_uri".to_string(), "/user".to_string());
        jwt.insert("jwt_aclcheck_uri".to_string(), "/acl".to_string());
        jwt.insert("jwt_mode".to_string(), "local".to_string());
        assert_eq!(
            validate_backend_options(BackendKind::Jwt, &jwt),
            Err(ffi::MOSQ_ERR_INVAL)
        );
    }
}
