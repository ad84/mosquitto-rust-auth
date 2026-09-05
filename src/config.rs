//! Configuration parsing and validation for the Rust auth core.
//!
//! The C shim passes raw pointers and loosely validated option arrays. This
//! module converts that input into owned Rust values, applies defaults, and
//! rejects backend-specific misconfiguration before the core is constructed.
//!
use std::collections::HashMap;

use libc::c_int;

use crate::ffi;

// Each core handle owns exactly one backend.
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
    pub cache_enabled: bool,
    pub cache_refresh: bool,
    pub log_level: ffi::rust_auth_log_level,
    pub log_to_broker: bool,
    pub log_to_stderr: bool,
    pub options: HashMap<String, String>,
}

impl RustAuthConfig {
    /// Builds a validated Rust config snapshot from the raw C ABI struct.
    pub fn from_ffi(config: &ffi::rust_auth_core_config) -> Result<Self, c_int> {
        // Parse string options first so backend validation can reason over a
        // single owned map.
        let options = parse_options(config.options, config.option_count)?;
        let backend = parse_backend(&options)?;
        validate_known_options(backend, &options)?;
        validate_option_values(backend, &options)?;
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
            cache_enabled: config.cache_enabled,
            cache_refresh: config.cache_refresh,
            log_level: config.log_level,
            log_to_broker: config.log_to_broker,
            log_to_stderr: config.log_to_stderr,
            options,
        })
    }

    /// Returns a configured option value.
    pub fn option(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(String::as_str)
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
    let raw = options
        .get("backend")
        .map(String::as_str)
        .ok_or(ffi::MOSQ_ERR_INVAL)?;

    match raw {
        "files" => Ok(BackendKind::Files),
        "http" => Ok(BackendKind::Http),
        "jwt" => Ok(BackendKind::Jwt),
        _ => Err(ffi::MOSQ_ERR_INVAL),
    }
}

fn validate_known_options(
    backend: BackendKind,
    options: &HashMap<String, String>,
) -> Result<(), c_int> {
    const COMMON: &[&str] = &[
        "backend",
        "register",
        "http_timeout_ms",
        "shutdown_timeout_ms",
        "log_level",
        "log_dest",
        "cache",
        "auth_cache_seconds",
        "acl_cache_seconds",
        "auth_jitter_seconds",
        "acl_jitter_seconds",
        "cache_refresh",
    ];
    const FILES: &[&str] = &["files_password_path", "files_acl_path", "files_hasher"];
    const HTTP: &[&str] = &[
        "http_host",
        "http_port",
        "http_getuser_uri",
        "http_aclcheck_uri",
        "http_superuser_uri",
        "http_response_mode",
        "http_params_mode",
        "http_method",
        "http_user_agent",
        "http_verify_peer",
        "http_with_tls",
    ];
    const JWT: &[&str] = &[
        "jwt_host",
        "jwt_port",
        "jwt_getuser_uri",
        "jwt_aclcheck_uri",
        "jwt_superuser_uri",
        "jwt_response_mode",
        "jwt_params_mode",
        "jwt_method",
        "jwt_user_agent",
        "jwt_verify_peer",
        "jwt_with_tls",
    ];

    let backend_options = match backend {
        BackendKind::Files => FILES,
        BackendKind::Http => HTTP,
        BackendKind::Jwt => JWT,
    };

    if options
        .keys()
        .any(|key| !COMMON.contains(&key.as_str()) && !backend_options.contains(&key.as_str()))
    {
        return Err(ffi::MOSQ_ERR_INVAL);
    }

    Ok(())
}

fn validate_option_values(
    backend: BackendKind,
    options: &HashMap<String, String>,
) -> Result<(), c_int> {
    let choice = |key: &str, allowed: &[&str]| {
        options.get(key).is_none_or(|value| {
            allowed
                .iter()
                .any(|candidate| value.eq_ignore_ascii_case(candidate))
        })
    };
    let boolean = |key: &str| choice(key, &["true", "false", "yes", "no", "on", "off", "1", "0"]);

    if !choice(
        "log_level",
        &["debug", "info", "notice", "warn", "warning", "error", "err"],
    ) || !choice("log_dest", &["broker", "stderr", "both"])
    {
        return Err(ffi::MOSQ_ERR_INVAL);
    }

    let prefix = match backend {
        BackendKind::Files => return Ok(()),
        BackendKind::Http => "http",
        BackendKind::Jwt => "jwt",
    };

    if !choice(
        &format!("{prefix}_response_mode"),
        &["status", "text", "json"],
    ) || !choice(&format!("{prefix}_params_mode"), &["json", "form"])
        || !choice(&format!("{prefix}_method"), &["POST", "GET", "PUT"])
        || !boolean(&format!("{prefix}_verify_peer"))
        || !boolean(&format!("{prefix}_with_tls"))
    {
        return Err(ffi::MOSQ_ERR_INVAL);
    }

    Ok(())
}

fn validate_backend_options(
    backend: BackendKind,
    options: &HashMap<String, String>,
) -> Result<(), c_int> {
    // Validation stays intentionally strict so startup fails before any callback
    // path can observe a half-configured backend.
    let has = |key: &str| -> bool { options.get(key).is_some_and(|v| !v.is_empty()) };

    match backend {
        BackendKind::Files => {
            if !has("files_password_path") && !has("files_acl_path") {
                return Err(ffi::MOSQ_ERR_INVAL);
            }
            let register = options.get("register").map(String::as_str);
            let registers = |callback: &str| {
                register.is_none_or(|value| {
                    value
                        .split(',')
                        .map(str::trim)
                        .any(|item| item.eq_ignore_ascii_case(callback))
                })
            };

            if registers("user") && (!has("files_password_path") || !has("files_hasher")) {
                return Err(ffi::MOSQ_ERR_INVAL);
            }
            if registers("acl") && !has("files_acl_path") {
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
    if value.is_empty() { None } else { Some(value) }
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

    fn make_core_config(options: &[ffi::mosquitto_opt]) -> ffi::rust_auth_core_config {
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
            cache_enabled: true,
            cache_refresh: false,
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
        let (_strings, options) = make_options(&[("backend", "http"), ("backend", "jwt")]);

        let parsed =
            parse_options(options.as_ptr(), options.len() as c_int).expect("parsed options");

        assert_eq!(parsed.get("backend").map(String::as_str), Some("jwt"));
    }

    #[test]
    fn option_returns_exact_key_only() {
        let mut options = HashMap::new();
        options.insert("http_host".to_string(), "direct-host".to_string());
        options.insert("http_port".to_string(), "5081".to_string());

        let config = RustAuthConfig {
            backend: BackendKind::Http,
            broker_version: None,
            http_timeout_ms: 5_000,
            shutdown_timeout_ms: 1_000,
            auth_cache_seconds: 30,
            acl_cache_seconds: 30,
            auth_jitter_seconds: 0,
            acl_jitter_seconds: 0,
            cache_enabled: false,
            cache_refresh: false,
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
    fn from_ffi_sanitizes_bounds_and_accepts_http_options() {
        let (strings, options) = make_options(&[
            ("backend", "http"),
            ("http_host", "backend"),
            ("http_port", "5081"),
            ("http_getuser_uri", "/user"),
            ("http_aclcheck_uri", "/acl"),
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
        assert_eq!(parsed.option("http_host"), Some("backend"));
        drop(strings);
    }

    #[test]
    fn validate_backend_options_rejects_invalid_backend_shapes() {
        let mut files = HashMap::new();
        files.insert("backend".to_string(), "files".to_string());
        files.insert(
            "files_password_path".to_string(),
            "/tmp/passwords".to_string(),
        );
        assert_eq!(
            validate_backend_options(BackendKind::Files, &files),
            Err(ffi::MOSQ_ERR_INVAL)
        );

        let mut jwt = HashMap::new();
        jwt.insert("backend".to_string(), "jwt".to_string());
        jwt.insert("jwt_host".to_string(), "backend".to_string());
        jwt.insert("jwt_port".to_string(), "5081".to_string());
        jwt.insert("jwt_getuser_uri".to_string(), "/user".to_string());
        jwt.insert("jwt_aclcheck_uri".to_string(), "/acl".to_string());
        assert_eq!(validate_backend_options(BackendKind::Jwt, &jwt), Ok(()));
    }

    #[test]
    fn validate_known_options_rejects_removed_and_cross_backend_keys() {
        let mut options = HashMap::new();
        options.insert("backend".to_string(), "http".to_string());
        options.insert("backends".to_string(), "http".to_string());
        assert_eq!(
            validate_known_options(BackendKind::Http, &options),
            Err(ffi::MOSQ_ERR_INVAL)
        );

        options.remove("backends");
        options.insert("jwt_host".to_string(), "backend".to_string());
        assert_eq!(
            validate_known_options(BackendKind::Http, &options),
            Err(ffi::MOSQ_ERR_INVAL)
        );
    }
}
