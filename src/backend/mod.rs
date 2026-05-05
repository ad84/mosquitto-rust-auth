//! Backend abstraction and backend selection.
//!
//! Each backend is responsible only for translating a broker auth request into
//! a grant, reject, or error result. The core handles all shared concerns.
//!
//! # Go / TypeScript orientation
//!
//! `pub trait Backend` is Rust's equivalent of a Go interface or a TypeScript
//! interface type.  Any struct that provides matching `auth_user`, `auth_acl`,
//! and (optionally) `cleanup` methods satisfies the trait.  Unlike Go, where
//! interface satisfaction is implicit, Rust requires an explicit
//! `impl Backend for MyType { ... }` block, which the compiler verifies.
//!
//! `fn cleanup(&self) {}` is a *default method implementation* — the trait
//! provides a no-op body so implementors that don't need cleanup don't have to
//! write it.  In Go you'd embed a struct with a no-op method; in TypeScript
//! you'd provide an optional method or a base class with an empty implementation.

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
