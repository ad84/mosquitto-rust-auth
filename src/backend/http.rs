//! HTTP username/password backend.
//!
//! This backend maps broker auth requests into the legacy HTTP plugin contract
//! and delegates request encoding and response parsing to `http_client`.
//!
//! # Go / TypeScript orientation
//!
//! `type RequestExecutor = fn(...)` is a *function pointer type alias*.  In Go
//! the equivalent is `type RequestExecutor func(...)`.  In TypeScript it would
//! be `type RequestExecutor = (...args: ...) => result`.  The field
//! `request_executor: RequestExecutor` on `HttpBackend` allows unit tests to
//! swap in a recording stub at construction time without touching the
//! production code path — the same pattern as dependency injection via a
//! function argument in Go or a mock function in Jest.
//!
//! `Arc<dyn TransportDebugLogger>` is a shared reference-counted pointer to a
//! logger interface.  In Go you'd hold an `io.Writer` or custom `Logger`
//! interface; in TypeScript you'd pass a `Logger` interface.  `Arc` is needed
//! because `CoreLogger` is also held by the core, so ownership is shared.

use crate::config::RustAuthConfig;
use crate::ffi;
use crate::http_client::{
    build_agent, execute_request, HttpClientConfig, HttpEndpoint, HttpRequestParams, ParamsMode,
    ResponseMode, TransportDebugLogger,
};
use std::sync::Arc;

// Swappable executor hook used by unit tests to observe outbound requests.
type RequestExecutor =
    fn(
        &ureq::Agent,
        &HttpEndpoint,
        &HttpRequestParams,
        Option<&str>,
        &str,
        &dyn TransportDebugLogger,
    ) -> ffi::rust_auth_auth_result;

// Implements the classic username/password remote backend. It delegates all HTTP
// serialization details to `http_client` and focuses on option mapping.
pub struct HttpBackend {
    agent: ureq::Agent,
    user_endpoint: HttpEndpoint,
    superuser_endpoint: Option<HttpEndpoint>,
    acl_endpoint: HttpEndpoint,
    transport_logger: Arc<dyn TransportDebugLogger>,
    request_executor: RequestExecutor,
}

impl HttpBackend {
    /// Builds the HTTP backend from normalized broker options.
    pub fn new(config: &RustAuthConfig, transport_logger: Arc<dyn TransportDebugLogger>) -> Self {
        // Keep compatibility with the older `http_timeout` seconds option while
        // falling back to the shared millisecond timeout from the core config.
        let verify_peer = option_true(config.option("http_verify_peer"));
        let with_tls = option_true(config.option("http_with_tls"));
        let fallback_timeout_seconds = (config.http_timeout_ms / 1000).clamp(1, 60);

        let timeout_seconds = config
            .option("http_timeout")
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|value| *value > 0 && *value <= 600)
            .unwrap_or(fallback_timeout_seconds);
        let client_cfg = HttpClientConfig::from_timeout_ms(timeout_seconds * 1000, verify_peer);

        let response_mode = parse_response_mode(config.option("http_response_mode"));
        let params_mode = parse_params_mode(config.option("http_params_mode"));
        let method = parse_method(config.option("http_method"));
        let user_agent = parse_user_agent(
            config.option("http_user_agent"),
            config.broker_version.as_deref(),
        );

        let host = config.option("http_host").unwrap_or_default().to_string();
        let port = config.option("http_port").unwrap_or_default().to_string();
        let user_uri = config
            .option("http_getuser_uri")
            .unwrap_or_default()
            .to_string();
        let acl_uri = config
            .option("http_aclcheck_uri")
            .unwrap_or_default()
            .to_string();
        let superuser_uri = config
            .option("http_superuser_uri")
            .unwrap_or_default()
            .to_string();

        let user_endpoint = HttpEndpoint {
            host: host.clone(),
            port: port.clone(),
            uri: user_uri,
            method: method.clone(),
            with_tls,
            user_agent: Some(user_agent.clone()),
            params_mode,
            response_mode,
            json_empty_as_null: false,
        };
        let acl_endpoint = HttpEndpoint {
            host: host.clone(),
            port: port.clone(),
            uri: acl_uri,
            method: method.clone(),
            with_tls,
            user_agent: Some(user_agent.clone()),
            params_mode,
            response_mode,
            json_empty_as_null: false,
        };
        let superuser_endpoint = if superuser_uri.is_empty() {
            None
        } else {
            Some(HttpEndpoint {
                host,
                port,
                uri: superuser_uri,
                method,
                with_tls,
                user_agent: Some(user_agent),
                params_mode,
                response_mode,
                json_empty_as_null: false,
            })
        };

        Self {
            agent: build_agent(&client_cfg),
            user_endpoint,
            superuser_endpoint,
            acl_endpoint,
            transport_logger,
            request_executor: execute_request,
        }
    }

    // Small indirection that keeps auth methods straightforward and unit-testable.
    fn execute(
        &self,
        endpoint: &HttpEndpoint,
        params: &HttpRequestParams,
        bearer_token: Option<&str>,
        operation: &str,
    ) -> ffi::rust_auth_auth_result {
        (self.request_executor)(
            &self.agent,
            endpoint,
            params,
            bearer_token,
            operation,
            self.transport_logger.as_ref(),
        )
    }
}

impl super::Backend for HttpBackend {
    fn auth_user(&self, request: &ffi::rust_auth_auth_user_request) -> ffi::rust_auth_auth_result {
        // Match the parameter names the existing HTTP fixtures and broker plugin expect.
        let mut params = HttpRequestParams::new();
        params.push("username", ffi::c_string_or_empty(request.username));
        params.push("password", ffi::c_string_or_empty(request.password));
        params.push("clientid", ffi::c_string_or_empty(request.client_id));

        self.execute(&self.user_endpoint, &params, None, "auth-user")
    }

    fn auth_acl(&self, request: &ffi::rust_auth_auth_acl_request) -> ffi::rust_auth_auth_result {
        if request.topic.is_null() {
            return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
        }

        // Optional superuser checks short-circuit positive answers and transport
        // errors before the backend attempts the more specific ACL call.
        if let Some(superuser_endpoint) = &self.superuser_endpoint {
            let mut params = HttpRequestParams::new();
            params.push("username", ffi::c_string_or_empty(request.username));
            let result = self.execute(superuser_endpoint, &params, None, "superuser");

            if matches!(
                result,
                ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
                    | ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
            ) {
                return result;
            }
        }

        let mut params = HttpRequestParams::new();
        params.push("username", ffi::c_string_or_empty(request.username));
        params.push("clientid", ffi::c_string_or_empty(request.client_id));
        params.push("topic", ffi::c_string_or_empty(request.topic));
        params.push("acc", request.access.to_string());

        self.execute(&self.acl_endpoint, &params, None, "auth-acl")
    }
}

fn parse_response_mode(mode: Option<&str>) -> ResponseMode {
    // Unrecognized values fall back to status-code mode for compatibility.
    match mode {
        Some("json") => ResponseMode::Json,
        Some("text") => ResponseMode::Text,
        _ => ResponseMode::Status,
    }
}

fn parse_params_mode(mode: Option<&str>) -> ParamsMode {
    // JSON remains the default because it is the least ambiguous transport format.
    match mode {
        Some("form") => ParamsMode::Form,
        _ => ParamsMode::Json,
    }
}

fn parse_method(method: Option<&str>) -> String {
    // Restrict methods to the known legacy set instead of forwarding arbitrary verbs.
    match method {
        Some("GET") => "GET".to_string(),
        Some("PUT") => "PUT".to_string(),
        Some("POST") => "POST".to_string(),
        _ => "POST".to_string(),
    }
}

fn parse_user_agent(override_value: Option<&str>, broker_version: Option<&str>) -> String {
    // The default user agent preserves the broker version when available, but any
    // configured override is sanitized before it reaches an HTTP header.
    let sanitized_version = sanitize_header_value(broker_version.unwrap_or_default());
    let default_ua = if sanitized_version.is_empty() {
        "mosquitto".to_string()
    } else {
        format!("mosquitto-{sanitized_version}")
    };

    match override_value {
        Some(value) => {
            let cleaned = sanitize_header_value(value);
            if cleaned.is_empty() {
                default_ua
            } else {
                cleaned
            }
        }
        None => default_ua,
    }
}

fn sanitize_header_value(value: &str) -> String {
    // Strip control characters so caller-provided header values cannot break the request.
    value
        .chars()
        .filter(|ch| {
            let code = *ch as u32;
            code >= 0x20 && code != 0x7f
        })
        .collect()
}

fn option_true(value: Option<&str>) -> bool {
    value.is_some_and(|raw| {
        raw == "1" || raw.eq_ignore_ascii_case("true") || raw.eq_ignore_ascii_case("yes")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Backend;
    use crate::config::BackendKind;
    use std::collections::{HashMap, VecDeque};
    use std::ffi::CString;
    use std::sync::{Mutex, OnceLock};

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct RecordedCall {
        agent_id: usize,
        uri: String,
        operation: String,
        params: Vec<(String, String)>,
        bearer_token: Option<String>,
    }

    struct NoopLogger;

    impl TransportDebugLogger for NoopLogger {
        fn is_debug_enabled(&self) -> bool {
            false
        }

        fn debug(&self, _message: &str) {}
    }

    #[derive(Default)]
    struct RecorderState {
        calls: Vec<RecordedCall>,
        results: VecDeque<ffi::rust_auth_auth_result>,
    }

    fn recorder() -> &'static Mutex<RecorderState> {
        static RECORDER: OnceLock<Mutex<RecorderState>> = OnceLock::new();
        RECORDER.get_or_init(|| Mutex::new(RecorderState::default()))
    }

    fn test_lock() -> &'static Mutex<()> {
        static TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        TEST_LOCK.get_or_init(|| Mutex::new(()))
    }

    fn reset_recorder(results: &[ffi::rust_auth_auth_result]) {
        let mut state = recorder().lock().unwrap_or_else(|e| e.into_inner());
        state.calls.clear();
        state.results = results.iter().copied().collect();
    }

    fn take_calls() -> Vec<RecordedCall> {
        let mut state = recorder().lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut state.calls)
    }

    fn record_execute(
        agent: &ureq::Agent,
        endpoint: &HttpEndpoint,
        params: &HttpRequestParams,
        bearer_token: Option<&str>,
        operation: &str,
        _logger: &dyn TransportDebugLogger,
    ) -> ffi::rust_auth_auth_result {
        let mut state = recorder().lock().unwrap_or_else(|e| e.into_inner());
        state.calls.push(RecordedCall {
            agent_id: agent as *const ureq::Agent as usize,
            uri: endpoint.uri.clone(),
            operation: operation.to_string(),
            params: params.pairs.clone(),
            bearer_token: bearer_token.map(str::to_string),
        });
        state
            .results
            .pop_front()
            .unwrap_or(ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED)
    }

    fn make_config(options: &[(&str, &str)]) -> RustAuthConfig {
        let options = options
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect::<HashMap<_, _>>();

        RustAuthConfig {
            backend: BackendKind::Http,
            broker_version: Some("2.1.0".to_string()),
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
            log_level: ffi::rust_auth_log_level::RUST_AUTH_LOG_LEVEL_INFO,
            log_to_broker: false,
            log_to_stderr: false,
            options,
        }
    }

    fn make_backend(options: &[(&str, &str)]) -> HttpBackend {
        let mut backend = HttpBackend::new(&make_config(options), Arc::new(NoopLogger));
        backend.request_executor = record_execute;
        backend
    }

    #[test]
    fn auth_user_maps_expected_params() {
        let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        reset_recorder(&[ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED]);
        let backend = make_backend(&[
            ("http_host", "backend"),
            ("http_port", "5081"),
            ("http_getuser_uri", "/user"),
            ("http_aclcheck_uri", "/acl"),
        ]);
        let username = CString::new("alice").expect("cstring");
        let password = CString::new("secret").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let request = ffi::rust_auth_auth_user_request {
            username: username.as_ptr(),
            password: password.as_ptr(),
            client_id: client_id.as_ptr(),
        };

        let result = backend.auth_user(&request);
        let calls = take_calls();

        assert_eq!(
            result,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].uri, "/user");
        assert_eq!(calls[0].operation, "auth-user");
        assert_eq!(calls[0].bearer_token, None);
        assert_eq!(
            calls[0].params,
            vec![
                ("username".to_string(), "alice".to_string()),
                ("password".to_string(), "secret".to_string()),
                ("clientid".to_string(), "cid-1".to_string()),
            ]
        );
    }

    #[test]
    fn auth_acl_short_circuits_when_superuser_grants() {
        let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        reset_recorder(&[ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED]);
        let backend = make_backend(&[
            ("http_host", "backend"),
            ("http_port", "5081"),
            ("http_getuser_uri", "/user"),
            ("http_aclcheck_uri", "/acl"),
            ("http_superuser_uri", "/superuser"),
        ]);
        let username = CString::new("alice").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let topic = CString::new("topic/1").expect("cstring");
        let request = ffi::rust_auth_auth_acl_request {
            username: username.as_ptr(),
            client_id: client_id.as_ptr(),
            topic: topic.as_ptr(),
            access: 2,
        };

        let result = backend.auth_acl(&request);
        let calls = take_calls();

        assert_eq!(
            result,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].uri, "/superuser");
        assert_eq!(calls[0].operation, "superuser");
        assert_eq!(
            calls[0].params,
            vec![("username".to_string(), "alice".to_string())]
        );
    }

    #[test]
    fn auth_acl_falls_through_to_acl_endpoint_after_superuser_rejects() {
        let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        reset_recorder(&[
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
        ]);
        let backend = make_backend(&[
            ("http_host", "backend"),
            ("http_port", "5081"),
            ("http_getuser_uri", "/user"),
            ("http_aclcheck_uri", "/acl"),
            ("http_superuser_uri", "/superuser"),
        ]);
        let username = CString::new("alice").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let topic = CString::new("topic/1").expect("cstring");
        let request = ffi::rust_auth_auth_acl_request {
            username: username.as_ptr(),
            client_id: client_id.as_ptr(),
            topic: topic.as_ptr(),
            access: 4,
        };

        let result = backend.auth_acl(&request);
        let calls = take_calls();

        assert_eq!(
            result,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].uri, "/superuser");
        assert_eq!(calls[0].operation, "superuser");
        assert_eq!(calls[1].uri, "/acl");
        assert_eq!(calls[1].operation, "auth-acl");
        assert_eq!(
            calls[1].params,
            vec![
                ("username".to_string(), "alice".to_string()),
                ("clientid".to_string(), "cid-1".to_string()),
                ("topic".to_string(), "topic/1".to_string()),
                ("acc".to_string(), "4".to_string()),
            ]
        );
    }

    #[test]
    fn auth_acl_rejects_null_topic_before_executor_runs() {
        let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        reset_recorder(&[]);
        let backend = make_backend(&[
            ("http_host", "backend"),
            ("http_port", "5081"),
            ("http_getuser_uri", "/user"),
            ("http_aclcheck_uri", "/acl"),
        ]);
        let username = CString::new("alice").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let request = ffi::rust_auth_auth_acl_request {
            username: username.as_ptr(),
            client_id: client_id.as_ptr(),
            topic: std::ptr::null(),
            access: 2,
        };

        let result = backend.auth_acl(&request);

        assert_eq!(
            result,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
        );
        assert!(take_calls().is_empty());
    }

    #[test]
    fn parse_user_agent_strips_control_characters() {
        let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(
            parse_user_agent(Some("custom\r\nagent\u{7f}"), Some("2.1.0")),
            "customagent"
        );
        assert_eq!(parse_user_agent(None, Some("2.1\r\n.0")), "mosquitto-2.1.0");
    }

    #[test]
    fn backend_reuses_same_agent_across_requests() {
        let _guard = test_lock().lock().unwrap_or_else(|e| e.into_inner());
        reset_recorder(&[
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
        ]);
        let backend = make_backend(&[
            ("http_host", "backend"),
            ("http_port", "5081"),
            ("http_getuser_uri", "/user"),
            ("http_aclcheck_uri", "/acl"),
        ]);
        let username = CString::new("alice").expect("cstring");
        let password = CString::new("secret").expect("cstring");
        let client_id = CString::new("cid-1").expect("cstring");
        let request = ffi::rust_auth_auth_user_request {
            username: username.as_ptr(),
            password: password.as_ptr(),
            client_id: client_id.as_ptr(),
        };

        assert_eq!(
            backend.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );
        assert_eq!(
            backend.auth_user(&request),
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
        );

        let calls = take_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].agent_id, calls[1].agent_id);
    }
}
