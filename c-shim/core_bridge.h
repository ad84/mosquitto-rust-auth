#ifndef RUST_AUTH_C_SHIM_CORE_BRIDGE_H
#define RUST_AUTH_C_SHIM_CORE_BRIDGE_H

/*
 * C-facing bridge API used by the Mosquitto plugin shim. The implementation
 * lives in Rust, and this header keeps the call surface simple enough to
 * consume from C.
 */

#include <stdbool.h>

#include <mosquitto.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque Rust-owned core. C receives the pointer from rust_auth_core_create,
 * passes it back unchanged, and releases it exactly once with destroy.
 */
typedef struct rust_auth_core_handle rust_auth_core_handle;

typedef enum rust_auth_log_level {
  RUST_AUTH_LOG_LEVEL_ERROR = 0,
  RUST_AUTH_LOG_LEVEL_WARNING = 1,
  RUST_AUTH_LOG_LEVEL_INFO = 2,
  RUST_AUTH_LOG_LEVEL_DEBUG = 3
} rust_auth_log_level;

/* Mirrors the broker log callback shape so the core can log either through the
 * broker, stderr, or both without knowing who owns the destination.
 */
typedef void (*rust_auth_log_callback_fn)(int level, const char *message, void *userdata);

typedef enum rust_auth_auth_result {
  RUST_AUTH_AUTH_RESULT_REJECTED = 0,
  RUST_AUTH_AUTH_RESULT_GRANTED = 1,
  RUST_AUTH_AUTH_RESULT_ERROR = 2
} rust_auth_auth_result;

/* This struct is borrowed by rust_auth_core_create for the duration of that
 * call. The Rust core copies or validates anything it needs after init.
 */
typedef struct rust_auth_core_config {
  /* Static identity and raw option view supplied by the plugin loader. */
  const char *plugin_name;
  unsigned int plugin_api_version;
  const char *broker_version;
  const struct mosquitto_opt *options;
  int option_count;

  /* Global timeout controls. */
  int http_timeout_ms;
  int shutdown_timeout_ms;

  /* Cache controls shared by auth-user and ACL decisions. */
  int auth_cache_seconds;
  int acl_cache_seconds;
  int auth_jitter_seconds;
  int acl_jitter_seconds;
  int cache_sweep_minutes;

  /* Global runtime toggles. */
  bool cache_enabled;
  bool cache_refresh;
  bool cache_reset;

  /* Logging policy for the Rust core. */
  rust_auth_log_level log_level;
  bool log_to_broker;
  bool log_to_stderr;
  rust_auth_log_callback_fn log_callback;
  void *log_callback_userdata;
} rust_auth_core_config;

/* Request structs borrow Mosquitto-owned callback data for one call into Rust.
 * The core must copy any string data it wants to retain beyond the call.
 */
typedef struct rust_auth_auth_user_request {
  /* Password may carry a real password or another credential such as a JWT,
   * depending on which backend is configured.
   */
  const char *username;
  const char *password;
  const char *client_id;
} rust_auth_auth_user_request;

typedef struct rust_auth_auth_acl_request {
  /* access uses Mosquitto's ACL bitmask values. */
  const char *username;
  const char *client_id;
  const char *topic;
  int access;
} rust_auth_auth_acl_request;

/* Callback admission helpers let the plugin reject new broker work once
 * shutdown has started, then wait for in-flight callbacks to drain cleanly.
 */
bool rust_auth_core_enter_callback(rust_auth_core_handle *handle);
void rust_auth_core_leave_callback(rust_auth_core_handle *handle);
void rust_auth_core_begin_shutdown(rust_auth_core_handle *handle);

/* Core lifecycle: create once during plugin init, answer auth queries during
 * callback execution, destroy during plugin cleanup.
 */
void rust_auth_core_set_log_callback(
  rust_auth_core_handle *handle,
  rust_auth_log_callback_fn callback,
  void *userdata);
void rust_auth_core_log(
  rust_auth_core_handle *handle,
  rust_auth_log_level level,
  const char *component,
  const char *message);
const char *rust_auth_core_version(void);
int rust_auth_core_create(const rust_auth_core_config *config, rust_auth_core_handle **handle_out);

/* Auth functions return Mosquitto-style call status codes. The logical
 * grant/reject/error decision is written through result_out.
 */
int rust_auth_core_auth_user(
    rust_auth_core_handle *handle,
    const rust_auth_auth_user_request *request,
    rust_auth_auth_result *result_out);
int rust_auth_core_auth_acl(
  rust_auth_core_handle *handle,
  const rust_auth_auth_acl_request *request,
  rust_auth_auth_result *result_out);
void rust_auth_core_destroy(rust_auth_core_handle *handle);

#ifdef __cplusplus
}
#endif

#endif
