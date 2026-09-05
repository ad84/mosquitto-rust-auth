//! Backend abstraction and backend selection.
//!
//! Each backend is responsible only for translating a broker auth request into
//! a grant, reject, or error result. The core handles all shared concerns.
//!
#![deny(unsafe_code)]
pub mod files;
pub mod http;
pub mod jwt;

use crate::config::{BackendKind, RustAuthConfig};
use crate::ffi;
use crate::http_client::TransportDebugLogger;
use libc::c_int;
use std::sync::Arc;

// All backend implementations expose the same two Mosquitto callback operations.
// The core owns lifecycle, caching, and logging; backends only answer auth queries.
pub trait Backend: Send + Sync {
    /// Handles username/password authorization.
    fn auth_user(&self, request: &ffi::rust_auth_auth_user_request) -> ffi::rust_auth_auth_result;
    /// Handles ACL authorization.
    fn auth_acl(&self, request: &ffi::rust_auth_auth_acl_request) -> ffi::rust_auth_auth_result;
    /// Releases backend-owned resources during core shutdown.
    fn cleanup(&self) {}
}

// Backend selection happens once at startup after configuration validation.
/// Constructs the configured backend implementation.
pub fn create_backend(
    config: &RustAuthConfig,
    transport_logger: Arc<dyn TransportDebugLogger>,
) -> Result<Box<dyn Backend>, c_int> {
    match config.backend {
        BackendKind::Files => {
            files::FilesBackend::new(config).map(|b| Box::new(b) as Box<dyn Backend>)
        }
        BackendKind::Http => Ok(Box::new(http::HttpBackend::new(config, transport_logger))),
        BackendKind::Jwt => Ok(Box::new(jwt::JwtBackend::new(config, transport_logger))),
    }
}
