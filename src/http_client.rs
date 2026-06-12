//! Shared HTTP transport helpers for the remote backends.
//!
//! The HTTP and JWT backends differ mostly in how they map broker fields into
//! HTTP parameters. This module centralizes request construction, encoding, and
//! response parsing so both backends follow the same transport contract.
//!
//! # Go / TypeScript orientation
//!
//! `pub trait TransportDebugLogger: Send + Sync` is an interface with
//! *trait bounds*.  `Send` means values of this type can be moved to another
//! thread (like Go's normal value semantics).  `Sync` means shared references
//! (`&T`) can be sent to another thread (like protecting data with a
//! `sync.RWMutex` that allows concurrent reads).  Both bounds are required
//! because the logger is stored inside `Arc` and accessed from multiple
//! threads.
//!
//! `pub fn debug_lazy<F: FnOnce() -> String>` is a *generic function* — `F` is
//! a type parameter constrained to be a callable that produces a `String`.  In
//! Go you'd write `func DebugLazy(logger Logger, formatter func() string)`.
//! In TypeScript you'd write `debugLazy(logger: Logger, formatter: () => string)`.
//! The lazy evaluation avoids building the debug string when debug logging is
//! disabled — the same optimisation as Go's `if logger.IsDebug() { ... }` guard.
//!
//! `ResponseMode` and `ParamsMode` are plain C-like enums — equivalent to
//! TypeScript's `const enum` or Go's `const (... = iota)` block.  They are
//! `#[derive(Copy, Clone)]` which means they are bitwise-copyable (no heap
//! allocation, no reference counting), just like integers.

use std::io::{self, Read};
use std::time::Duration;

use form_urlencoded::Serializer;
use serde::Serialize;
use serde::ser::SerializeMap;
use serde_json::Value;
use ureq::http::Response;
use ureq::tls::TlsConfig;

use crate::ffi;

const MAX_SUCCESS_RESPONSE_BODY_BYTES: usize = 64 * 1024;
const MAX_ERROR_RESPONSE_DRAIN_BYTES: u64 = 4 * 1024;
const HTTP_MAX_IDLE_CONNECTIONS: usize = 128;
const HTTP_MAX_IDLE_CONNECTIONS_PER_HOST: usize = 32;
const DEBUG_BODY_PREVIEW_CHARS: usize = 240;
const DEBUG_TOKEN_PREFIX_CHARS: usize = 12;

type UreqResponse = Response<ureq::Body>;

// Tiny transport-facing logger interface used by HTTP/JWT backends.
// Implementations can reuse the core broker sink while keeping this module
// free of core ownership and callback details.
pub trait TransportDebugLogger: Send + Sync {
    fn is_debug_enabled(&self) -> bool;
    fn debug(&self, message: &str);
}

pub fn debug_lazy<F>(logger: &dyn TransportDebugLogger, formatter: F)
where
    F: FnOnce() -> String,
{
    if logger.is_debug_enabled() {
        logger.debug(&formatter());
    }
}

// Mirrors the response-shape variants exposed by the legacy C plugin options.
// Keeping the enum small lets the backends normalize transport handling here and
// leave policy decisions to the caller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseMode {
    Status,
    Text,
    Json,
}

// The HTTP backends support JSON request bodies and classic form encoding. The
// backend layer selects one mode per endpoint family and reuses the same request
// builder for user, superuser, and ACL checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParamsMode {
    Json,
    Form,
}

#[derive(Clone, Debug)]
pub struct HttpClientConfig {
    pub timeout: Duration,
    pub verify_peer: bool,
}

// Endpoint metadata stays separate from request parameters so the HTTP and JWT
// backends can share transport logic while varying only their field mapping.
#[derive(Clone, Debug)]
pub struct HttpEndpoint {
    pub host: String,
    pub port: String,
    pub uri: String,
    pub method: String,
    pub with_tls: bool,
    pub user_agent: Option<String>,
    pub params_mode: ParamsMode,
    pub response_mode: ResponseMode,
    pub json_empty_as_null: bool,
}

#[derive(Clone, Debug)]
pub struct HttpRequestParams {
    pub pairs: Vec<(String, String)>,
}

impl HttpRequestParams {
    /// Creates an empty parameter list while preserving insertion order for later serialization.
    pub fn new() -> Self {
        Self { pairs: Vec::new() }
    }

    // Preserve insertion order so test expectations and upstream services see a
    // stable payload layout.
    pub fn push(&mut self, key: &str, value: String) {
        self.pairs.push((key.to_string(), value));
    }
}

impl HttpClientConfig {
    // The original plugin treated non-positive values as misconfiguration and
    // fell back to a short default timeout instead of disabling timeouts.
    /// Builds a transport config from a millisecond timeout and TLS verification flag.
    pub fn from_timeout_ms(timeout_ms: i32, verify_peer: bool) -> Self {
        let ms = if timeout_ms <= 0 { 5000 } else { timeout_ms } as u64;
        Self {
            timeout: Duration::from_millis(ms),
            verify_peer,
        }
    }
}

/// Builds the shared `ureq` agent used by the remote backends.
pub fn build_agent(config: &HttpClientConfig) -> ureq::Agent {
    // Keep timeout behavior centralized here so both HTTP and JWT backends share
    // identical transport limits.
    let mut builder = ureq::Agent::config_builder()
        .timeout_global(Some(config.timeout))
        .max_idle_connections(HTTP_MAX_IDLE_CONNECTIONS)
        .max_idle_connections_per_host(HTTP_MAX_IDLE_CONNECTIONS_PER_HOST)
        .http_status_as_error(false);

    if !config.verify_peer {
        // `verify_peer = false` is intentionally dangerous and should only be
        // used for local test setups with self-signed certificates.
        builder = builder.tls_config(TlsConfig::builder().disable_verification(true).build());
    }

    ureq::Agent::new_with_config(builder.build())
}

/// Executes one backend request and maps transport outcomes into auth results.
pub fn execute_request(
    agent: &ureq::Agent,
    endpoint: &HttpEndpoint,
    params: &HttpRequestParams,
    bearer_token: Option<&str>,
    operation: &str,
    logger: &dyn TransportDebugLogger,
) -> ffi::rust_auth_auth_result {
    let debug_enabled = logger.is_debug_enabled();

    if let Some(token) = bearer_token
        && !is_safe_header_value(token)
    {
        debug_lazy(logger, || {
            format!("op={operation} phase=request result=error detail=unsafe-authorization-header")
        });
        return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
    }

    // The backends intentionally reject form-encoded GET-style requests because
    // the original plugin only ever wrote form data in request bodies.
    let body = match endpoint.params_mode {
        ParamsMode::Json => match build_json_body(params, endpoint.json_empty_as_null) {
            Some(encoded) => encoded,
            None => {
                debug_lazy(logger, || {
                    format!(
                        "op={operation} phase=request result=error detail=request-json-encode-failed"
                    )
                });
                return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
            }
        },
        ParamsMode::Form => {
            if endpoint.method != "POST" && endpoint.method != "PUT" {
                debug_lazy(logger, || {
                    format!(
                        "op={operation} phase=request result=error detail=form-mode-requires-post-or-put method={}",
                        endpoint.method
                    )
                });
                return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
            }
            percent_encode_form(params)
        }
    };

    let url = build_url(endpoint);

    if debug_enabled {
        let auth_summary = bearer_token
            .map(redact_bearer_token)
            .unwrap_or_else(|| "none".to_string());
        debug_lazy(logger, || {
            format!(
                "op={operation} phase=request method={} url={} params_mode={} response_mode={} auth={}",
                endpoint.method,
                escape_log_value(&url),
                params_mode_name(endpoint.params_mode),
                response_mode_name(endpoint.response_mode),
                auth_summary
            )
        });

        let ordered_preview = build_ordered_payload_preview(
            params,
            endpoint.params_mode,
            endpoint.json_empty_as_null,
        );
        debug_lazy(logger, || {
            format!(
                "op={operation} phase=request payload={}",
                truncate_log_value(&ordered_preview, DEBUG_BODY_PREVIEW_CHARS)
            )
        });
    }

    let started = std::time::Instant::now();

    let mut request = match endpoint.method.as_str() {
        "GET" => agent.get(&url).force_send_body(),
        "POST" => agent.post(&url),
        "PUT" => agent.put(&url),
        _ => {
            debug_lazy(logger, || {
                format!(
                    "op={operation} phase=request result=error detail=unsupported-method method={}",
                    endpoint.method
                )
            });
            return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
        }
    };

    match endpoint.params_mode {
        ParamsMode::Json => {
            request = request.header("Content-Type", "application/json");
        }
        ParamsMode::Form => {
            request = request.header("Content-Type", "application/x-www-form-urlencoded");
        }
    }

    if let Some(user_agent) = endpoint.user_agent.as_deref() {
        request = request.header("User-Agent", user_agent);
    }

    if let Some(token) = bearer_token {
        request = request.header("Authorization", format!("Bearer {token}"));
    }

    // Transport errors map to plugin errors so Mosquitto can distinguish backend
    // failures from explicit authorization rejections.
    let response = request.send(body.as_str());
    match response {
        Ok(resp) => {
            let status = resp.status().as_u16();
            if !(200..300).contains(&status) {
                let result = if status >= 500 {
                    ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
                } else {
                    ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED
                };

                if debug_enabled {
                    let error_preview = drain_error_body_preview(resp);
                    let elapsed_ms = started.elapsed().as_millis();
                    debug_lazy(logger, || {
                        format!(
                            "op={operation} phase=error status={} result={} latency_ms={} detail={}",
                            status,
                            auth_result_name(result),
                            elapsed_ms,
                            truncate_log_value(&error_preview, DEBUG_BODY_PREVIEW_CHARS)
                        )
                    });
                } else {
                    drain_error_body(resp);
                }

                return result;
            }

            let parse = parse_success_response(resp, endpoint.response_mode);
            if debug_enabled {
                let elapsed_ms = started.elapsed().as_millis();
                debug_lazy(logger, || {
                    let mut line = format!(
                        "op={operation} phase=response status={} result={} latency_ms={}",
                        status,
                        auth_result_name(parse.result),
                        elapsed_ms
                    );
                    if let Some(detail) = parse.detail {
                        line.push_str(" detail=");
                        line.push_str(detail);
                    }
                    line
                });
            }
            parse.result
        }
        Err(error) => {
            let result = ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
            if debug_enabled {
                let elapsed_ms = started.elapsed().as_millis();
                debug_lazy(logger, || {
                    format!(
                        "op={operation} phase=error result={} latency_ms={} detail={}",
                        auth_result_name(result),
                        elapsed_ms,
                        truncate_log_value(
                            &escape_log_value(&error.to_string()),
                            DEBUG_BODY_PREVIEW_CHARS
                        )
                    )
                });
            }
            result
        }
    }
}

fn build_url(endpoint: &HttpEndpoint) -> String {
    // Endpoints store their parts separately because configuration arrives that
    // way from broker options and tests often assert on individual fields.
    let scheme = if endpoint.with_tls { "https" } else { "http" };
    format!(
        "{scheme}://{}:{}{}",
        endpoint.host, endpoint.port, endpoint.uri
    )
}

fn build_json_body(params: &HttpRequestParams, empty_as_null: bool) -> Option<String> {
    // JWT mode uses `null` for empty payloads so upstream services can treat the
    // request as an authenticated probe rather than an empty object submission.
    if params.pairs.is_empty() {
        return Some(if empty_as_null {
            "null".to_string()
        } else {
            "{}".to_string()
        });
    }

    let mut body = Vec::with_capacity(estimate_json_body_capacity(params));
    let mut serializer = serde_json::Serializer::new(&mut body);

    JsonBody(params).serialize(&mut serializer).ok()?;
    String::from_utf8(body).ok()
}

fn estimate_json_body_capacity(params: &HttpRequestParams) -> usize {
    let mut capacity = 2;

    for (index, (key, value)) in params.pairs.iter().enumerate() {
        if index > 0 {
            capacity += 1;
        }

        capacity += key.len() + value.len() + 6;
    }

    capacity
}

struct JsonBody<'a>(&'a HttpRequestParams);

impl Serialize for JsonBody<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut root = serializer.serialize_map(Some(self.0.pairs.len()))?;

        for (key, value) in &self.0.pairs {
            if key == "acc" {
                // ACL access values must stay numeric because the HTTP fixtures and
                // the original plugin expect integers, not quoted strings.
                let access = value.parse::<i64>().map_err(serde::ser::Error::custom)?;
                root.serialize_entry(key, &access)?;
                continue;
            }

            root.serialize_entry(key, value)?;
        }

        root.end()
    }
}

fn percent_encode_form(params: &HttpRequestParams) -> String {
    let mut serializer = Serializer::new(String::new());
    for (key, value) in &params.pairs {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

fn is_safe_header_value(value: &str) -> bool {
    !value.chars().any(|ch| ch.is_ascii_control())
}

fn params_mode_name(mode: ParamsMode) -> &'static str {
    match mode {
        ParamsMode::Json => "json",
        ParamsMode::Form => "form",
    }
}

fn response_mode_name(mode: ResponseMode) -> &'static str {
    match mode {
        ResponseMode::Status => "status",
        ResponseMode::Text => "text",
        ResponseMode::Json => "json",
    }
}

fn auth_result_name(result: ffi::rust_auth_auth_result) -> &'static str {
    match result {
        ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED => "granted",
        ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED => "rejected",
        ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR => "error",
    }
}

fn truncate_log_value(value: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }

    let total = value.chars().count();
    if total <= max_chars {
        return escape_log_value(value);
    }

    let prefix: String = value.chars().take(max_chars).collect();
    format!(
        "{}...(truncated,total_chars={})",
        escape_log_value(&prefix),
        total
    )
}

fn escape_log_value(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_control() {
            escaped.push_str(&format!("\\x{:02X}", ch as u32));
        } else if ch == '\\' {
            escaped.push_str("\\\\");
        } else {
            escaped.push(ch);
        }
    }
    escaped
}

fn redact_bearer_token(token: &str) -> String {
    let total_len = token.chars().count();
    let visible_prefix_len = if total_len <= 1 {
        0
    } else {
        DEBUG_TOKEN_PREFIX_CHARS.min(total_len.saturating_sub(1))
    };
    let prefix: String = token.chars().take(visible_prefix_len).collect();
    format!(
        "bearer(prefix={},len={})",
        escape_log_value(&prefix),
        total_len
    )
}
/// Shared option helpers used by HTTP and JWT backends.
pub(crate) fn parse_response_mode(mode: Option<&str>) -> ResponseMode {
    // Unrecognized values fall back to status-code mode for compatibility.
    match mode {
        Some("json") => ResponseMode::Json,
        Some("text") => ResponseMode::Text,
        _ => ResponseMode::Status,
    }
}

pub(crate) fn parse_params_mode(mode: Option<&str>) -> ParamsMode {
    // JSON remains the default because it is the least ambiguous transport format.
    match mode {
        Some("form") => ParamsMode::Form,
        _ => ParamsMode::Json,
    }
}

pub(crate) fn parse_method(method: Option<&str>) -> String {
    // Restrict methods to the known legacy set instead of forwarding arbitrary verbs.
    match method {
        Some("GET") => "GET".to_string(),
        Some("PUT") => "PUT".to_string(),
        Some("POST") => "POST".to_string(),
        _ => "POST".to_string(),
    }
}

pub(crate) fn parse_user_agent(
    override_value: Option<&str>,
    broker_version: Option<&str>,
) -> String {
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

pub(crate) fn sanitize_header_value(value: &str) -> String {
    // Strip control characters so caller-provided header values cannot break the request.
    value
        .chars()
        .filter(|ch| {
            let code = *ch as u32;
            code >= 0x20 && code != 0x7f
        })
        .collect()
}

pub(crate) fn option_true(value: Option<&str>) -> bool {
    value.is_some_and(|raw| {
        raw == "1" || raw.eq_ignore_ascii_case("true") || raw.eq_ignore_ascii_case("yes")
    })
}

fn build_ordered_payload_preview(
    params: &HttpRequestParams,
    params_mode: ParamsMode,
    json_empty_as_null: bool,
) -> String {
    let mut ordered = params.pairs.clone();
    ordered.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let ordered_params = HttpRequestParams { pairs: ordered };

    match params_mode {
        ParamsMode::Json => build_json_body(&ordered_params, json_empty_as_null)
            .map(|body| escape_log_value(&body))
            .unwrap_or_else(|| "<json-encode-error>".to_string()),
        ParamsMode::Form => escape_log_value(&percent_encode_form(&ordered_params)),
    }
}

fn drain_error_body(response: UreqResponse) {
    let mut body = response.into_body();
    let mut reader = body.as_reader().take(MAX_ERROR_RESPONSE_DRAIN_BYTES);
    let _ = io::copy(&mut reader, &mut io::sink());
}

fn drain_error_body_preview(response: UreqResponse) -> String {
    let mut body = response.into_body();
    let mut reader = body
        .as_reader()
        .take(MAX_ERROR_RESPONSE_DRAIN_BYTES.saturating_add(1));
    let mut bytes = Vec::new();
    if reader.read_to_end(&mut bytes).is_err() {
        return "<error-body-read-failed>".to_string();
    }

    let was_truncated = bytes.len() > MAX_ERROR_RESPONSE_DRAIN_BYTES as usize;
    if was_truncated {
        bytes.truncate(MAX_ERROR_RESPONSE_DRAIN_BYTES as usize);
    }

    let mut text = escape_log_value(&String::from_utf8_lossy(&bytes));
    if was_truncated {
        text.push_str("...(truncated)");
    }
    text
}

fn read_limited_text_body(response: UreqResponse) -> Option<String> {
    let mut body = response.into_body();
    let mut reader = body
        .as_reader()
        .take((MAX_SUCCESS_RESPONSE_BODY_BYTES as u64) + 1);
    let mut bytes = Vec::new();

    if reader.read_to_end(&mut bytes).is_err() {
        return None;
    }

    if bytes.len() > MAX_SUCCESS_RESPONSE_BODY_BYTES {
        return None;
    }

    String::from_utf8(bytes).ok()
}

#[cfg(test)]
fn percent_encode(value: &str) -> String {
    let mut serializer = Serializer::new(String::new());
    serializer.append_pair("", value);
    serializer.finish()[1..].to_string()
}

struct ParseSuccessOutcome {
    result: ffi::rust_auth_auth_result,
    detail: Option<&'static str>,
}

fn parse_success_response(response: UreqResponse, mode: ResponseMode) -> ParseSuccessOutcome {
    match mode {
        // Status mode treats any 2xx response as authorization success.
        ResponseMode::Status => ParseSuccessOutcome {
            result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
            detail: None,
        },
        ResponseMode::Text => {
            let body = match read_limited_text_body(response) {
                Some(body) => body,
                None => {
                    return ParseSuccessOutcome {
                        result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
                        detail: Some("text-body-read-failed"),
                    };
                }
            };

            // The historical plugin contract is intentionally strict here: only
            // the exact string `ok` grants access.
            if body == "ok" {
                ParseSuccessOutcome {
                    result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
                    detail: None,
                }
            } else {
                ParseSuccessOutcome {
                    result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED,
                    detail: Some("text-body-not-ok"),
                }
            }
        }
        ResponseMode::Json => {
            let body = match read_limited_text_body(response) {
                Some(body) => body,
                None => {
                    return ParseSuccessOutcome {
                        result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
                        detail: Some("json-body-read-failed"),
                    };
                }
            };

            let parsed = match serde_json::from_str::<Value>(&body) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return ParseSuccessOutcome {
                        result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
                        detail: Some("json-parse-failed"),
                    };
                }
            };

            // JSON mode looks for the smallest possible contract: a top-level
            // boolean `ok` field.
            match parsed.get("ok").and_then(Value::as_bool) {
                Some(true) => ParseSuccessOutcome {
                    result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
                    detail: None,
                },
                Some(false) => ParseSuccessOutcome {
                    result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED,
                    detail: None,
                },
                None => ParseSuccessOutcome {
                    result: ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
                    detail: Some("json-ok-missing-or-invalid"),
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    struct TestLogger {
        debug_enabled: bool,
        debug_calls: AtomicUsize,
    }

    impl TransportDebugLogger for TestLogger {
        fn is_debug_enabled(&self) -> bool {
            self.debug_enabled
        }

        fn debug(&self, _message: &str) {
            self.debug_calls.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn spawn_test_server(response: &'static str) -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind listener");
        let port = listener.local_addr().expect("listener addr").port();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let mut buffer = [0_u8; 1024];
            let _ = stream.read(&mut buffer);
            stream
                .write_all(response.as_bytes())
                .expect("write response");
            stream.flush().expect("flush response");
        });

        (port, handle)
    }

    fn execute_with_response(
        response: &'static str,
        mode: ResponseMode,
    ) -> ffi::rust_auth_auth_result {
        let (port, handle) = spawn_test_server(response);
        let agent = build_agent(&HttpClientConfig::from_timeout_ms(1_000, true));
        let endpoint = HttpEndpoint {
            host: "127.0.0.1".to_string(),
            port: port.to_string(),
            uri: "/check".to_string(),
            method: "POST".to_string(),
            with_tls: false,
            user_agent: None,
            params_mode: ParamsMode::Json,
            response_mode: mode,
            json_empty_as_null: false,
        };
        let logger = TestLogger {
            debug_enabled: false,
            debug_calls: AtomicUsize::new(0),
        };

        let result = execute_request(
            &agent,
            &endpoint,
            &HttpRequestParams::new(),
            None,
            "test",
            &logger,
        );
        handle.join().expect("join server thread");
        result
    }

    fn execute_with_response_owned(
        response: String,
        mode: ResponseMode,
    ) -> ffi::rust_auth_auth_result {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind listener");
        let port = listener.local_addr().expect("listener addr").port();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept connection");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            let mut buffer = [0_u8; 1024];
            let _ = stream.read(&mut buffer);
            stream
                .write_all(response.as_bytes())
                .expect("write response");
            stream.flush().expect("flush response");
        });

        let agent = build_agent(&HttpClientConfig::from_timeout_ms(1_000, true));
        let endpoint = HttpEndpoint {
            host: "127.0.0.1".to_string(),
            port: port.to_string(),
            uri: "/check".to_string(),
            method: "POST".to_string(),
            with_tls: false,
            user_agent: None,
            params_mode: ParamsMode::Json,
            response_mode: mode,
            json_empty_as_null: false,
        };
        let logger = TestLogger {
            debug_enabled: false,
            debug_calls: AtomicUsize::new(0),
        };

        let result = execute_request(
            &agent,
            &endpoint,
            &HttpRequestParams::new(),
            None,
            "test",
            &logger,
        );
        handle.join().expect("join server thread");
        result
    }

    #[test]
    fn build_json_body_encodes_acl_acc_as_number() {
        let mut params = HttpRequestParams::new();
        params.push("username", "alice".to_string());
        params.push("acc", "1".to_string());

        let body = build_json_body(&params, false).expect("json body");
        assert!(body.contains("\"username\":\"alice\""));
        assert!(body.contains("\"acc\":1"));
    }

    #[test]
    fn form_percent_encoding_matches_expected_shape() {
        let mut params = HttpRequestParams::new();
        params.push("topic", "a/b c".to_string());
        params.push("clientid", "id:1".to_string());

        let body = percent_encode_form(&params);
        assert_eq!(body, "topic=a%2Fb+c&clientid=id%3A1");
    }

    #[test]
    fn build_json_body_respects_empty_body_mode() {
        let params = HttpRequestParams::new();

        assert_eq!(build_json_body(&params, false).as_deref(), Some("{}"));
        assert_eq!(build_json_body(&params, true).as_deref(), Some("null"));
    }

    #[test]
    fn build_json_body_rejects_non_numeric_acl_acc() {
        let mut params = HttpRequestParams::new();
        params.push("acc", "not-a-number".to_string());

        assert_eq!(build_json_body(&params, false), None);
    }

    #[test]
    fn percent_encode_escapes_reserved_and_control_bytes() {
        assert_eq!(
            percent_encode("line\nwith/slash%"),
            "line%0Awith%2Fslash%25"
        );
    }

    #[test]
    fn build_url_respects_tls_and_port() {
        let endpoint = HttpEndpoint {
            host: "127.0.0.1".to_string(),
            port: "5081".to_string(),
            uri: "/user".to_string(),
            method: "POST".to_string(),
            with_tls: true,
            user_agent: None,
            params_mode: ParamsMode::Json,
            response_mode: ResponseMode::Status,
            json_empty_as_null: false,
        };

        assert_eq!(build_url(&endpoint), "https://127.0.0.1:5081/user");
    }

    #[test]
    fn header_value_rejects_control_bytes() {
        assert!(is_safe_header_value("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!is_safe_header_value("token\r\nX-Injected: y"));
        assert!(!is_safe_header_value("abc\0def"));
    }

    #[test]
    fn execute_request_rejects_oversized_text_body() {
        let body = "a".repeat(MAX_SUCCESS_RESPONSE_BODY_BYTES + 1);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );

        let result = execute_with_response_owned(response, ResponseMode::Text);
        assert_eq!(
            result,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
        );
    }

    #[test]
    fn execute_request_returns_error_for_server_error_status() {
        let result = execute_with_response(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 25\r\nConnection: close\r\n\r\n{\"ok\":false,\"error\":\"x\"}",
            ResponseMode::Json,
        );

        assert_eq!(
            result,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
        );
    }

    #[test]
    fn execute_request_returns_error_for_malformed_json_response() {
        let result = execute_with_response(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 6\r\nConnection: close\r\n\r\n{\"ok\":",
            ResponseMode::Json,
        );

        assert_eq!(
            result,
            ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
        );
    }

    #[test]
    fn payload_preview_is_deterministic_across_param_order() {
        let mut params_a = HttpRequestParams::new();
        params_a.push("z", "9".to_string());
        params_a.push("a", "1".to_string());

        let mut params_b = HttpRequestParams::new();
        params_b.push("a", "1".to_string());
        params_b.push("z", "9".to_string());

        assert_eq!(
            build_ordered_payload_preview(&params_a, ParamsMode::Json, false),
            build_ordered_payload_preview(&params_b, ParamsMode::Json, false)
        );
        assert_eq!(
            build_ordered_payload_preview(&params_a, ParamsMode::Form, false),
            build_ordered_payload_preview(&params_b, ParamsMode::Form, false)
        );
    }

    #[test]
    fn redact_bearer_token_logs_only_prefix_and_length() {
        let token = "abcdefghijklmnop";
        let redacted = redact_bearer_token(token);

        assert!(redacted.contains("prefix=abcdefghijkl"));
        assert!(redacted.contains("len=16"));
        assert!(!redacted.contains("mnop"));
    }

    #[test]
    fn redact_bearer_token_never_logs_full_short_token() {
        let token = "short";
        let redacted = redact_bearer_token(token);

        assert!(redacted.contains("len=5"));
        assert!(!redacted.contains("prefix=short"));
    }

    #[test]
    fn debug_lazy_does_not_invoke_formatter_when_disabled() {
        let logger = TestLogger {
            debug_enabled: false,
            debug_calls: AtomicUsize::new(0),
        };
        let formatter_calls = AtomicUsize::new(0);

        debug_lazy(&logger, || {
            formatter_calls.fetch_add(1, Ordering::SeqCst);
            "line".to_string()
        });

        assert_eq!(formatter_calls.load(Ordering::SeqCst), 0);
        assert_eq!(logger.debug_calls.load(Ordering::SeqCst), 0);
    }
}
