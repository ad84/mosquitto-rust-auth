//! Shared HTTP transport helpers for the remote backends.
//!
//! The HTTP and JWT backends differ mostly in how they map broker fields into
//! HTTP parameters. This module centralizes request construction, encoding, and
//! response parsing so both backends follow the same transport contract.

use std::time::Duration;

use form_urlencoded::Serializer;
use serde::ser::SerializeMap;
use serde::Serialize;
use serde_json::Value;

use crate::ffi;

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
pub fn build_agent(_config: &HttpClientConfig) -> ureq::Agent {
    // ureq handles timeout enforcement for the full request lifecycle. TLS peer
    // verification is carried in config for API parity with the C implementation,
    // even though the current agent builder uses the library defaults.
    let _verify_peer = _config.verify_peer;
    ureq::AgentBuilder::new().timeout(_config.timeout).build()
}

/// Executes one backend request and maps transport outcomes into auth results.
pub fn execute_request(
    agent: &ureq::Agent,
    endpoint: &HttpEndpoint,
    params: &HttpRequestParams,
    bearer_token: Option<&str>,
) -> ffi::rust_auth_auth_result {
    // The backends intentionally reject form-encoded GET-style requests because
    // the original plugin only ever wrote form data in request bodies.
    let body = match endpoint.params_mode {
        ParamsMode::Json => match build_json_body(params, endpoint.json_empty_as_null) {
            Some(encoded) => encoded,
            None => return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
        },
        ParamsMode::Form => {
            if endpoint.method != "POST" && endpoint.method != "PUT" {
                return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR;
            }
            percent_encode_form(params)
        }
    };

    let mut request = agent.request(&endpoint.method, &build_url(endpoint));
    match endpoint.params_mode {
        ParamsMode::Json => {
            request = request.set("Content-Type", "application/json");
        }
        ParamsMode::Form => {
            request = request.set("Content-Type", "application/x-www-form-urlencoded");
        }
    }

    if let Some(user_agent) = endpoint.user_agent.as_deref() {
        request = request.set("User-Agent", user_agent);
    }

    if let Some(token) = bearer_token {
        request = request.set("Authorization", &format!("Bearer {token}"));
    }

    // Transport errors map to plugin errors so Mosquitto can distinguish backend
    // failures from explicit authorization rejections.
    let response = request.send_string(&body);
    match response {
        Ok(resp) => parse_success_response(resp, endpoint.response_mode),
        Err(ureq::Error::Status(status, resp)) => {
            let _ = resp.into_string();
            if status >= 500 {
                ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR
            } else {
                ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED
            }
        }
        Err(ureq::Error::Transport(_)) => ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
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

#[cfg(test)]
fn percent_encode(value: &str) -> String {
    let mut serializer = Serializer::new(String::new());
    serializer.append_pair("", value);
    serializer.finish()[1..].to_string()
}

fn parse_success_response(
    response: ureq::Response,
    mode: ResponseMode,
) -> ffi::rust_auth_auth_result {
    match mode {
        // Status mode treats any 2xx response as authorization success.
        ResponseMode::Status => ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
        ResponseMode::Text => {
            let body = match response.into_string() {
                Ok(body) => body,
                Err(_) => return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
            };

            // The historical plugin contract is intentionally strict here: only
            // the exact string `ok` grants access.
            if body == "ok" {
                ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED
            } else {
                ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED
            }
        }
        ResponseMode::Json => {
            let body = match response.into_string() {
                Ok(body) => body,
                Err(_) => return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
            };

            let parsed = match serde_json::from_str::<Value>(&body) {
                Ok(parsed) => parsed,
                Err(_) => return ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
            };

            // JSON mode looks for the smallest possible contract: a top-level
            // boolean `ok` field.
            match parsed.get("ok").and_then(Value::as_bool) {
                Some(true) => ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_GRANTED,
                Some(false) => ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_REJECTED,
                None => ffi::rust_auth_auth_result::RUST_AUTH_AUTH_RESULT_ERROR,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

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

        let result = execute_request(&agent, &endpoint, &HttpRequestParams::new(), None);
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
}
