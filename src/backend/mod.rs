pub mod files;
pub mod http;
pub mod jwt;

use crate::config::{BackendKind, RustAuthConfig};
use crate::ffi;
use libc::c_int;

// All backend implementations expose the same two Mosquitto callback operations.
// The core owns lifecycle, caching, and logging; backends only answer auth queries.
pub trait Backend: Send + Sync {
    fn auth_user(&self, request: &ffi::rust_auth_auth_user_request) -> ffi::rust_auth_auth_result;
    fn auth_acl(&self, request: &ffi::rust_auth_auth_acl_request) -> ffi::rust_auth_auth_result;
    fn cleanup(&self) {}
}

// Backend selection happens once at startup after configuration validation.
pub fn create_backend(config: &RustAuthConfig) -> Result<Box<dyn Backend>, c_int> {
    match config.backend {
        BackendKind::Files => files::FilesBackend::new(config).map(|b| Box::new(b) as Box<dyn Backend>),
        BackendKind::Http => Ok(Box::new(http::HttpBackend::new(config))),
        BackendKind::Jwt => Ok(Box::new(jwt::JwtBackend::new(config))),
    }
}
