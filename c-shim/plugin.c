#define _POSIX_C_SOURCE 200809L

/*
 * Mosquitto plugin entry points implemented in C so they match the broker ABI
 * directly. This layer is intentionally thin: it parses broker options,
 * registers the right callbacks, and forwards decisions into the shared Rust
 * bridge core.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <mosquitto.h>
/* Mosquitto packages expose the plugin headers under different include paths
 * across distros and versions, so prefer the nested modern path when present
 * and fall back to the older flat header names.
 */
#if defined(__has_include)
#if __has_include(<mosquitto/broker_plugin.h>)
#include <mosquitto/broker_plugin.h>
#elif __has_include(<mosquitto_plugin.h>)
#include <mosquitto_plugin.h>
#else
#error "Mosquitto plugin API headers not found"
#endif
#else
#include <mosquitto_plugin.h>
#endif

#if defined(__has_include)
#if __has_include(<mosquitto/broker.h>)
#include <mosquitto/broker.h>
#elif __has_include(<mosquitto_broker.h>)
#include <mosquitto_broker.h>
#else
#error "Mosquitto broker plugin headers not found"
#endif
#else
#include <mosquitto_broker.h>
#endif

#include "core_bridge.h"
#include "plugin_state.h"

#define RUST_AUTH_NAME "mosquitto-rust-auth"
#define RUST_AUTH_DEFAULT_HTTP_TIMEOUT_MS 5000
#define RUST_AUTH_SHUTDOWN_DEFAULT_TIMEOUT_MS 1000

static const char *rust_auth_find_opt(const struct mosquitto_opt *options, int option_count, const char *key);

static const char *rust_auth_log_level_name(rust_auth_log_level level)
{
  switch (level) {
  case RUST_AUTH_LOG_LEVEL_ERROR:
    return "error";
  case RUST_AUTH_LOG_LEVEL_WARNING:
    return "warning";
  case RUST_AUTH_LOG_LEVEL_INFO:
    return "info";
  case RUST_AUTH_LOG_LEVEL_DEBUG:
    return "debug";
  default:
    return "info";
  }
}

static const char *rust_auth_log_dest_name(bool to_broker, bool to_stderr)
{
  if (to_broker && to_stderr) {
    return "both";
  }

  if (to_stderr) {
    return "stderr";
  }

  return "broker";
}

static const char *rust_auth_callback_mode_name(bool register_basic_auth, bool register_acl)
{
  if (register_basic_auth && register_acl) {
    return "basic-auth,acl-check";
  }

  if (register_basic_auth) {
    return "basic-auth";
  }

  if (register_acl) {
    return "acl-check";
  }

  return "none";
}

/* The Rust core validates the configured backend list. The shim only peeks at
 * `backends` for startup logging, using the first token as a concise summary.
 */
static void rust_auth_backend_name_for_log(
    const struct mosquitto_opt *options,
    int option_count,
    char *backend_name_out,
    size_t backend_name_out_len)
{
  const char *backends_opt;
  const char *start;
  const char *end;
  size_t name_len;

  if (backend_name_out == NULL || backend_name_out_len == 0) {
    return;
  }

  backends_opt = rust_auth_find_opt(options, option_count, "backends");
  if (backends_opt == NULL || backends_opt[0] == '\0') {
    snprintf(backend_name_out, backend_name_out_len, "unknown");
    return;
  }

  start = backends_opt;
  while (*start == ' ' || *start == '\t') {
    start++;
  }

  end = start;
  while (*end != '\0' && *end != ',') {
    end++;
  }
  while (end > start && (end[-1] == ' ' || end[-1] == '\t')) {
    end--;
  }

  if (end <= start) {
    snprintf(backend_name_out, backend_name_out_len, "unknown");
    return;
  }

  name_len = (size_t)(end - start);
  if (name_len >= backend_name_out_len) {
    name_len = backend_name_out_len - 1;
  }

  memcpy(backend_name_out, start, name_len);
  backend_name_out[name_len] = '\0';

  /* `jwt_remote` remains accepted as a compatibility spelling, but startup
   * logs use the shorter backend name users see in the current examples.
   */
  if (strcasecmp(backend_name_out, "jwt_remote") == 0) {
    snprintf(backend_name_out, backend_name_out_len, "jwt");
  }
}

static char *rust_auth_trim_in_place(char *value)
{
  char *end;

  if (value == NULL) {
    return NULL;
  }

  while (*value == ' ' || *value == '\t') {
    value++;
  }

  end = value + strlen(value);
  while (end > value && (end[-1] == ' ' || end[-1] == '\t')) {
    end--;
  }
  *end = '\0';

  return value;
}

/* Register tokens are user-facing config, so parsing is intentionally strict:
 * unknown words and empty segments fail plugin init instead of being ignored.
 */
static int rust_auth_parse_register_tokens(
    char *value,
    bool allow_superuser,
    bool *basic_auth_enabled_out,
    bool *acl_enabled_out)
{
  char *cursor;
  char *saveptr = NULL;
  bool basic_auth_enabled = false;
  bool acl_enabled = false;

  if (value == NULL || basic_auth_enabled_out == NULL || acl_enabled_out == NULL) {
    return MOSQ_ERR_INVAL;
  }

  cursor = strtok_r(value, ",", &saveptr);
  while (cursor != NULL) {
    cursor = rust_auth_trim_in_place(cursor);

    if (*cursor == '\0') {
      return MOSQ_ERR_INVAL;
    }

    if (strcasecmp(cursor, "user") == 0) {
      basic_auth_enabled = true;
    } else if (strcasecmp(cursor, "acl") == 0) {
      acl_enabled = true;
    } else if (allow_superuser && strcasecmp(cursor, "superuser") == 0) {
      acl_enabled = true;
    } else {
      return MOSQ_ERR_INVAL;
    }

    cursor = strtok_r(NULL, ",", &saveptr);
  }

  *basic_auth_enabled_out = basic_auth_enabled;
  *acl_enabled_out = acl_enabled;
  return (basic_auth_enabled || acl_enabled) ? MOSQ_ERR_SUCCESS : MOSQ_ERR_INVAL;
}

/* Older config styles infer registration from the backend list and each
 * `<backend>_register` option. The explicit `rust_auth_register` override is
 * checked first and wins when present.
 */
static int rust_auth_parse_register_option(
    const struct mosquitto_opt *options,
    int option_count,
    bool *basic_auth_enabled_out,
    bool *acl_enabled_out)
{
  const char *register_opt;
  const char *backends_opt;
  char *backends_copy;
  char *copy;
  char *cursor;
  char *saveptr = NULL;
  bool basic_auth_enabled = false;
  bool acl_enabled = false;

  if (basic_auth_enabled_out == NULL || acl_enabled_out == NULL || option_count < 0) {
    return MOSQ_ERR_INVAL;
  }

  register_opt = rust_auth_find_opt(options, option_count, "rust_auth_register");
  if (register_opt != NULL && register_opt[0] != '\0') {
    copy = strdup(register_opt);
    if (copy == NULL) {
      return MOSQ_ERR_NOMEM;
    }

    if (rust_auth_parse_register_tokens(copy, false, &basic_auth_enabled, &acl_enabled) != MOSQ_ERR_SUCCESS) {
      free(copy);
      return MOSQ_ERR_INVAL;
    }

    free(copy);
    *basic_auth_enabled_out = basic_auth_enabled;
    *acl_enabled_out = acl_enabled;
    return MOSQ_ERR_SUCCESS;
  }

  /* The backend list is user configuration owned by Mosquitto. This parser uses
   * a private copy because strtok_r mutates its input while deriving callback
   * registration coverage for the shim.
   */
  backends_opt = rust_auth_find_opt(options, option_count, "backends");
  if (backends_opt == NULL || backends_opt[0] == '\0') {
    *basic_auth_enabled_out = true;
    *acl_enabled_out = true;
    return MOSQ_ERR_SUCCESS;
  }

  backends_copy = strdup(backends_opt);
  if (backends_copy == NULL) {
    return MOSQ_ERR_NOMEM;
  }

  cursor = strtok_r(backends_copy, ",", &saveptr);
  while (cursor != NULL) {
    char *backend_name = rust_auth_trim_in_place(cursor);
    char register_key[128];
    int register_key_len;
    const char *backend_register_opt;
    bool backend_user_enabled = false;
    bool backend_acl_enabled = false;

    if (*backend_name == '\0') {
      free(backends_copy);
      return MOSQ_ERR_INVAL;
    }

    register_key_len = snprintf(register_key, sizeof(register_key), "%s_register", backend_name);
    if (register_key_len < 0 || (size_t)register_key_len >= sizeof(register_key)) {
      free(backends_copy);
      return MOSQ_ERR_INVAL;
    }
    backend_register_opt = rust_auth_find_opt(options, option_count, register_key);
    if (backend_register_opt == NULL || backend_register_opt[0] == '\0') {
      basic_auth_enabled = true;
      acl_enabled = true;
    } else {
      copy = strdup(backend_register_opt);
      if (copy == NULL) {
        free(backends_copy);
        return MOSQ_ERR_NOMEM;
      }

      if (rust_auth_parse_register_tokens(copy, true, &backend_user_enabled, &backend_acl_enabled) != MOSQ_ERR_SUCCESS) {
        free(copy);
        free(backends_copy);
        return MOSQ_ERR_INVAL;
      }

      free(copy);
      basic_auth_enabled = basic_auth_enabled || backend_user_enabled;
      acl_enabled = acl_enabled || backend_acl_enabled;
    }

    cursor = strtok_r(NULL, ",", &saveptr);
  }

  free(backends_copy);

  *basic_auth_enabled_out = basic_auth_enabled;
  *acl_enabled_out = acl_enabled;
  return (basic_auth_enabled || acl_enabled) ? MOSQ_ERR_SUCCESS : MOSQ_ERR_INVAL;
}

static int rust_auth_parse_nonnegative_int(const char *value, int *parsed_out)
{
  char *endptr = NULL;
  long parsed_value;

  if (parsed_out == NULL) {
    return MOSQ_ERR_INVAL;
  }

  if (value == NULL || value[0] == '\0') {
    return MOSQ_ERR_SUCCESS;
  }

  errno = 0;
  parsed_value = strtol(value, &endptr, 10);
  if (errno == ERANGE || endptr == value || *endptr != '\0' || parsed_value < 0 || parsed_value > 65535) {
    return MOSQ_ERR_INVAL;
  }

  *parsed_out = (int)parsed_value;
  return MOSQ_ERR_SUCCESS;
}

static int rust_auth_parse_cache_seconds(const char *value, int *parsed_out)
{
  return rust_auth_parse_nonnegative_int(value, parsed_out);
}

static int rust_auth_parse_timeout_ms(const char *value, int *timeout_out)
{
  char *endptr = NULL;
  long parsed_timeout;

  if (timeout_out == NULL) {
    return MOSQ_ERR_INVAL;
  }

  if (value == NULL || value[0] == '\0') {
    return MOSQ_ERR_SUCCESS;
  }

  errno = 0;
  parsed_timeout = strtol(value, &endptr, 10);
  if (errno == ERANGE || endptr == value || *endptr != '\0' || parsed_timeout <= 0 || parsed_timeout > 60000) {
    return MOSQ_ERR_INVAL;
  }

  *timeout_out = (int)parsed_timeout;
  return MOSQ_ERR_SUCCESS;
}

static rust_auth_log_level rust_auth_parse_log_level(const char *value)
{
  if (value == NULL || value[0] == '\0') {
    return RUST_AUTH_LOG_LEVEL_INFO;
  }

  if (strcasecmp(value, "debug") == 0) {
    return RUST_AUTH_LOG_LEVEL_DEBUG;
  }

  if (strcasecmp(value, "info") == 0 || strcasecmp(value, "notice") == 0) {
    return RUST_AUTH_LOG_LEVEL_INFO;
  }

  if (strcasecmp(value, "warn") == 0 || strcasecmp(value, "warning") == 0) {
    return RUST_AUTH_LOG_LEVEL_WARNING;
  }

  if (strcasecmp(value, "error") == 0 || strcasecmp(value, "err") == 0) {
    return RUST_AUTH_LOG_LEVEL_ERROR;
  }

  return RUST_AUTH_LOG_LEVEL_INFO;
}

static bool rust_auth_parse_log_dest(const char *value, bool *to_broker_out, bool *to_stderr_out)
{
  if (to_broker_out == NULL || to_stderr_out == NULL) {
    return false;
  }

  *to_broker_out = true;
  *to_stderr_out = false;

  if (value == NULL || value[0] == '\0') {
    return true;
  }

  if (strcasecmp(value, "stderr") == 0) {
    *to_broker_out = false;
    *to_stderr_out = true;
    return true;
  } else if (strcasecmp(value, "both") == 0) {
    *to_broker_out = true;
    *to_stderr_out = true;
    return true;
  } else if (strcasecmp(value, "broker") == 0) {
    *to_broker_out = true;
    *to_stderr_out = false;
    return true;
  }

  return false;
}

static void rust_auth_broker_log_callback(int level, const char *message, void *userdata)
{
  (void)userdata;

  if (message == NULL || message[0] == '\0') {
    return;
  }

  mosquitto_log_printf(level, "%s", message);
}

static const char *rust_auth_find_opt(const struct mosquitto_opt *options, int option_count, const char *key)
{
  int i;

  if (options == NULL || key == NULL || option_count < 0) {
    return NULL;
  }

  for (i = 0; i < option_count; i++) {
    if (options[i].key != NULL && strcmp(options[i].key, key) == 0) {
      return options[i].value;
    }
  }

  return NULL;
}

static int rust_auth_parse_bool(const char *value, bool *out)
{
  if (out == NULL) {
    return MOSQ_ERR_INVAL;
  }

  if (value == NULL || value[0] == '\0') {
    *out = false;
    return MOSQ_ERR_SUCCESS;
  }

  if (strcasecmp(value, "true") == 0 || strcmp(value, "1") == 0
      || strcasecmp(value, "yes") == 0 || strcasecmp(value, "on") == 0) {
    *out = true;
    return MOSQ_ERR_SUCCESS;
  }

  if (strcasecmp(value, "false") == 0 || strcmp(value, "0") == 0
      || strcasecmp(value, "no") == 0 || strcasecmp(value, "off") == 0) {
    *out = false;
    return MOSQ_ERR_SUCCESS;
  }

  return MOSQ_ERR_INVAL;
}

static const char *rust_auth_nullable_string(const char *value)
{
  return value != NULL ? value : "";
}

static const char *rust_auth_find_opt_with_alias(
    const struct mosquitto_opt *options,
    int option_count,
    const char *primary_key,
    const char *legacy_key)
{
  const char *value;

  value = rust_auth_find_opt(options, option_count, primary_key);
  if (value != NULL) {
    return value;
  }

  return legacy_key == NULL ? NULL : rust_auth_find_opt(options, option_count, legacy_key);
}

/* Centralize shim-owned/runtime option parsing here so plugin init can fail
 * before the Rust core is created and before any Mosquitto callbacks are
 * registered. Backend-specific validation remains in Rust, where the backend
 * implementations live.
 */
static int rust_auth_parse_core_config(
    const struct mosquitto_opt *options,
    int option_count,
    rust_auth_core_config *config)
{
  const char *cache_enabled_opt;
  const char *cache_type_opt;
  const char *backends_opt;
  const char *shutdown_timeout_opt;
  const char *http_timeout_opt;
  const char *log_dest_opt;
  bool log_dest_valid;
  int rc;

  if (config == NULL || option_count < 0) {
    return MOSQ_ERR_INVAL;
  }

  memset(config, 0, sizeof(*config));
  config->plugin_name = RUST_AUTH_NAME;
  config->options = options;
  config->option_count = option_count;
  cache_enabled_opt = rust_auth_find_opt_with_alias(options, option_count, "cache", "rust_auth_cache");
  rc = rust_auth_parse_bool(cache_enabled_opt, &config->cache_enabled);
  if (rc != MOSQ_ERR_SUCCESS) {
    mosquitto_log_printf(
        MOSQ_LOG_ERR,
        "[plugin] invalid cache value '%s'; expected true|false|yes|no|on|off|1|0",
        cache_enabled_opt != NULL ? cache_enabled_opt : "");
    return MOSQ_ERR_INVAL;
  }
  config->http_timeout_ms = RUST_AUTH_DEFAULT_HTTP_TIMEOUT_MS;
  config->shutdown_timeout_ms = RUST_AUTH_SHUTDOWN_DEFAULT_TIMEOUT_MS;
  config->auth_cache_seconds = 30;
  config->acl_cache_seconds = 30;
  config->auth_jitter_seconds = 0;
  config->acl_jitter_seconds = 0;
  config->log_level = rust_auth_parse_log_level(rust_auth_find_opt_with_alias(options, option_count, "log_level", "rust_auth_log_level"));
  log_dest_opt = rust_auth_find_opt_with_alias(options, option_count, "log_dest", "rust_auth_log_dest");
  log_dest_valid = rust_auth_parse_log_dest(log_dest_opt, &config->log_to_broker, &config->log_to_stderr);
  if (!log_dest_valid && log_dest_opt != NULL && log_dest_opt[0] != '\0') {
    mosquitto_log_printf(
        MOSQ_LOG_WARNING,
        "[plugin] invalid log_dest value '%s'; using 'broker' (expected: broker|stderr|both)",
        log_dest_opt);
  }
  config->log_callback = NULL;
  config->log_callback_userdata = NULL;
  config->cache_refresh = false;
  {
    const char *opt = rust_auth_find_opt_with_alias(options, option_count, "cache_refresh", "rust_auth_cache_refresh");
    rc = rust_auth_parse_bool(opt, &config->cache_refresh);
    if (rc != MOSQ_ERR_SUCCESS) {
      mosquitto_log_printf(
          MOSQ_LOG_ERR,
          "[plugin] invalid cache_refresh value '%s'; expected true|false|yes|no|on|off|1|0",
          opt != NULL ? opt : "");
      return MOSQ_ERR_INVAL;
    }
  }
  config->cache_reset = false;
  {
    const char *opt = rust_auth_find_opt_with_alias(options, option_count, "cache_reset", "rust_auth_cache_reset");
    rc = rust_auth_parse_bool(opt, &config->cache_reset);
    if (rc != MOSQ_ERR_SUCCESS) {
      mosquitto_log_printf(
          MOSQ_LOG_ERR,
          "[plugin] invalid cache_reset value '%s'; expected true|false|yes|no|on|off|1|0",
          opt != NULL ? opt : "");
      return MOSQ_ERR_INVAL;
    }
  }

  http_timeout_opt = rust_auth_find_opt(options, option_count, "rust_auth_http_timeout_ms");
rc = rust_auth_parse_timeout_ms(http_timeout_opt, &config->http_timeout_ms);
      if (rc != MOSQ_ERR_SUCCESS) {
        mosquitto_log_printf(
            MOSQ_LOG_ERR,
            "[plugin] invalid rust_auth_http_timeout_ms value '%s'; expected integer 1 through 60000",
            http_timeout_opt != NULL ? http_timeout_opt : "");
        return rc;
      }

  shutdown_timeout_opt = rust_auth_find_opt(options, option_count, "rust_auth_shutdown_timeout_ms");
rc = rust_auth_parse_timeout_ms(shutdown_timeout_opt, &config->shutdown_timeout_ms);
      if (rc != MOSQ_ERR_SUCCESS) {
        mosquitto_log_printf(
            MOSQ_LOG_ERR,
            "[plugin] invalid rust_auth_shutdown_timeout_ms value '%s'; expected integer 1 through 60000",
            shutdown_timeout_opt != NULL ? shutdown_timeout_opt : "");
        return rc;
      }

  if (config->cache_enabled) {
    cache_type_opt = rust_auth_find_opt_with_alias(options, option_count, "cache_type", "rust_auth_cache_type");
    if (cache_type_opt != NULL && cache_type_opt[0] != '\0' && strcasecmp(cache_type_opt, "redis") == 0) {
      /* This build only wires the Rust in-memory cache path. Reject Redis here
       * before the core is created so startup fails clearly.
       */
      return MOSQ_ERR_INVAL;
    }

rc = rust_auth_parse_cache_seconds(
        rust_auth_find_opt_with_alias(options, option_count, "auth_cache_seconds", "rust_auth_auth_cache_seconds"),
        &config->auth_cache_seconds);
      if (rc != MOSQ_ERR_SUCCESS) {
        mosquitto_log_printf(
            MOSQ_LOG_ERR,
            "[plugin] invalid auth_cache_seconds value '%s'; expected non‑negative integer <= 65535",
            rust_auth_find_opt_with_alias(options, option_count, "auth_cache_seconds", "rust_auth_auth_cache_seconds") != NULL ? rust_auth_find_opt_with_alias(options, option_count, "auth_cache_seconds", "rust_auth_auth_cache_seconds") : "");
        return rc;
      }

    rc = rust_auth_parse_cache_seconds(
        rust_auth_find_opt_with_alias(options, option_count, "acl_cache_seconds", "rust_auth_acl_cache_seconds"),
        &config->acl_cache_seconds);
    if (rc != MOSQ_ERR_SUCCESS) {
      return rc;
    }

    rc = rust_auth_parse_cache_seconds(
        rust_auth_find_opt_with_alias(
            options,
            option_count,
            "auth_jitter_seconds",
            "rust_auth_auth_jitter_seconds"),
        &config->auth_jitter_seconds);
    if (rc != MOSQ_ERR_SUCCESS) {
      return rc;
    }

    rc = rust_auth_parse_cache_seconds(
        rust_auth_find_opt_with_alias(options, option_count, "acl_jitter_seconds", "rust_auth_acl_jitter_seconds"),
        &config->acl_jitter_seconds);
    if (rc != MOSQ_ERR_SUCCESS) {
      return rc;
    }

    if (config->auth_jitter_seconds > config->auth_cache_seconds) {
      config->auth_jitter_seconds = config->auth_cache_seconds;
    }

    if (config->acl_jitter_seconds > config->acl_cache_seconds) {
      config->acl_jitter_seconds = config->acl_cache_seconds;
    }
  }

  backends_opt = rust_auth_find_opt(options, option_count, "backends");
  if (backends_opt == NULL || backends_opt[0] == '\0') {
    return MOSQ_ERR_INVAL;
  }

  return MOSQ_ERR_SUCCESS;
}

static int rust_auth_map_auth_result(rust_auth_auth_result result)
{
  /* Auth decisions fail closed: backend rejection and backend errors both deny
   * the username/password attempt from Mosquitto's point of view.
   */
  switch (result) {
  case RUST_AUTH_AUTH_RESULT_GRANTED:
    return MOSQ_ERR_SUCCESS;
  case RUST_AUTH_AUTH_RESULT_REJECTED:
    return MOSQ_ERR_AUTH;
  case RUST_AUTH_AUTH_RESULT_ERROR:
  default:
    return MOSQ_ERR_AUTH;
  }
}

static int rust_auth_map_acl_result(rust_auth_auth_result result)
{
  /* ACL decisions also fail closed, but use Mosquitto's ACL-specific denial
   * code so broker logs and callers see the correct failure class.
   */
  switch (result) {
  case RUST_AUTH_AUTH_RESULT_GRANTED:
    return MOSQ_ERR_SUCCESS;
  case RUST_AUTH_AUTH_RESULT_REJECTED:
    return MOSQ_ERR_ACL_DENIED;
  case RUST_AUTH_AUTH_RESULT_ERROR:
  default:
    return MOSQ_ERR_ACL_DENIED;
  }
}

static int rust_auth_basic_auth_callback(int event, void *event_data, void *user_data)
{
  struct mosquitto_evt_basic_auth *ed = event_data;
  rust_auth_state *state = (rust_auth_state *)user_data;
  rust_auth_auth_user_request request;
  rust_auth_auth_result result;
  int rc;

  if (event != MOSQ_EVT_BASIC_AUTH || ed == NULL || state == NULL || state->core == NULL) {
    return MOSQ_ERR_INVAL;
  }

  if (ed->client == NULL) {
    rust_auth_core_log(state->core, RUST_AUTH_LOG_LEVEL_WARNING, "plugin", "basic auth callback missing client");
    return MOSQ_ERR_INVAL;
  }

  /* Rejecting here is cheaper than entering the backend and discovering that
   * shutdown has already started while Mosquitto is still dispatching work.
   * Every successful enter below must be paired with leave before returning.
   */
  if (!rust_auth_core_enter_callback(state->core)) {
    rust_auth_core_log(state->core, RUST_AUTH_LOG_LEVEL_WARNING, "plugin", "basic auth callback rejected during shutdown");
    return MOSQ_ERR_AUTH;
  }

  /* Mosquitto owns these strings. The core only borrows them for this call, and
   * null values are normalized to empty strings before crossing into Rust.
   */
  request.username = rust_auth_nullable_string(ed->username);
  request.password = rust_auth_nullable_string(ed->password);
  request.client_id = rust_auth_nullable_string(mosquitto_client_id(ed->client));

  rc = rust_auth_core_auth_user(state->core, &request, &result);
  rust_auth_core_leave_callback(state->core);
  if (rc != MOSQ_ERR_SUCCESS) {
    rust_auth_core_log(state->core, RUST_AUTH_LOG_LEVEL_ERROR, "plugin", "basic auth callback failed to execute");
    return MOSQ_ERR_AUTH;
  }

  return rust_auth_map_auth_result(result);
}

static int rust_auth_acl_callback(int event, void *event_data, void *user_data)
{
  struct mosquitto_evt_acl_check *ed = event_data;
  rust_auth_state *state = (rust_auth_state *)user_data;
  rust_auth_auth_acl_request request;
  rust_auth_auth_result result;
  int rc;

  if (event != MOSQ_EVT_ACL_CHECK || ed == NULL || state == NULL || state->core == NULL) {
    return MOSQ_ERR_INVAL;
  }

  if (ed->client == NULL) {
    rust_auth_core_log(state->core, RUST_AUTH_LOG_LEVEL_WARNING, "plugin", "acl callback missing client");
    return MOSQ_ERR_INVAL;
  }

  /* The shutdown gate prevents new ACL work from entering Rust while cleanup is
   * waiting for already-entered callbacks to drain.
   */
  if (!rust_auth_core_enter_callback(state->core)) {
    rust_auth_core_log(state->core, RUST_AUTH_LOG_LEVEL_WARNING, "plugin", "acl callback rejected during shutdown");
    return MOSQ_ERR_ACL_DENIED;
  }

  if (ed->topic == NULL) {
    rust_auth_core_log(state->core, RUST_AUTH_LOG_LEVEL_WARNING, "plugin", "acl callback missing topic");
    rust_auth_core_leave_callback(state->core);
    return MOSQ_ERR_ACL_DENIED;
  }

  /* As with basic auth, event fields are borrowed only until this callback
   * returns; the Rust core must copy anything it needs to retain.
   */
  request.username = rust_auth_nullable_string(mosquitto_client_username(ed->client));
  request.client_id = rust_auth_nullable_string(mosquitto_client_id(ed->client));
  request.topic = ed->topic;
  request.access = ed->access;

  rc = rust_auth_core_auth_acl(state->core, &request, &result);
  rust_auth_core_leave_callback(state->core);
  if (rc != MOSQ_ERR_SUCCESS) {
    rust_auth_core_log(state->core, RUST_AUTH_LOG_LEVEL_ERROR, "plugin", "acl callback failed to execute");
    return MOSQ_ERR_ACL_DENIED;
  }

  return rust_auth_map_acl_result(result);
}

#if !defined(MOSQ_PLUGIN_VERSION)
#error "Mosquitto plugin API v5 headers are required (MOSQ_PLUGIN_VERSION is undefined)."
#elif MOSQ_PLUGIN_VERSION < 5
#error "Mosquitto plugin API v5 headers are required (MOSQ_PLUGIN_VERSION must be >= 5)."
#endif

MOSQUITTO_PLUGIN_DECLARE_VERSION(5);

static void rust_auth_log_startup_line(rust_auth_core_handle *core, char *line, int len)
{
  if (len < 0) {
    rust_auth_core_log(core, RUST_AUTH_LOG_LEVEL_WARNING, "plugin", "startup log line formatting failed");
    return;
  }

  if ((size_t)len >= 256) {
    line[252] = '.';
    line[253] = '.';
    line[254] = '.';
    line[255] = '\0';
  }

  rust_auth_core_log(core, RUST_AUTH_LOG_LEVEL_INFO, "plugin", line);
}

int mosquitto_plugin_init(mosquitto_plugin_id_t *identifier, void **user_data, struct mosquitto_opt *options, int option_count)
{
  char backend_name[32];
  char broker_version[32];
  int broker_version_len;
  int startup_log_len;
  char startup_log_line[256];
  const char *callback_mode;
  const char *plugin_version;
  bool register_acl;
  bool register_basic_auth;
  rust_auth_core_config config;
  rust_auth_state *state;
  int rc;

  if (identifier == NULL || user_data == NULL || option_count < 0) {
    return MOSQ_ERR_INVAL;
  }

  state = calloc(1, sizeof(*state));
  if (state == NULL) {
    return MOSQ_ERR_NOMEM;
  }

  broker_version_len = snprintf(broker_version, sizeof(broker_version), "%d.%d.%d", LIBMOSQUITTO_MAJOR, LIBMOSQUITTO_MINOR, LIBMOSQUITTO_REVISION);
  if (broker_version_len < 0 || (size_t)broker_version_len >= sizeof(broker_version)) {
    free(state);
    return MOSQ_ERR_UNKNOWN;
  }

  /* Decide callback coverage before the core exists so a parse failure cannot
   * leave partially initialized broker state behind.
   */
  rc = rust_auth_parse_register_option(options, option_count, &register_basic_auth, &register_acl);
  if (rc != MOSQ_ERR_SUCCESS) {
    free(state);
    return rc;
  }

  rc = rust_auth_parse_core_config(options, option_count, &config);
  if (rc != MOSQ_ERR_SUCCESS) {
    free(state);
    return rc;
  }

  config.plugin_api_version = MOSQ_PLUGIN_VERSION;
  config.broker_version = broker_version;
  config.log_callback = rust_auth_broker_log_callback;
  config.log_callback_userdata = NULL;

  /* Create the Rust core before registering callbacks so Mosquitto never sees a
   * callback user_data pointer whose core handle is incomplete.
   */
  rc = rust_auth_core_create(&config, &state->core);
  if (rc != MOSQ_ERR_SUCCESS) {
    free(state);
    return rc;
  }

  plugin_version = rust_auth_core_version();
  if (plugin_version == NULL || plugin_version[0] == '\0') {
    plugin_version = "unknown";
  }

  rc = mosquitto_plugin_set_info(identifier, config.plugin_name, plugin_version);
  if (rc != MOSQ_ERR_SUCCESS) {
    rust_auth_core_destroy(state->core);
    state->core = NULL;
    free(state);
    return rc;
  }

  rust_auth_backend_name_for_log(options, option_count, backend_name, sizeof(backend_name));
  callback_mode = rust_auth_callback_mode_name(register_basic_auth, register_acl);

  startup_log_len = snprintf(
      startup_log_line,
      sizeof(startup_log_line),
      "startup plugin_version=%s mosquitto_api=%u broker_lib=%s",
      plugin_version,
      (unsigned int)MOSQ_PLUGIN_VERSION,
      broker_version);
  rust_auth_log_startup_line(state->core, startup_log_line, startup_log_len);

  startup_log_len = snprintf(
      startup_log_line,
      sizeof(startup_log_line),
      "startup backend=%s callbacks=%s log_level=%s log_dest=%s",
      backend_name,
      callback_mode,
      rust_auth_log_level_name(config.log_level),
      rust_auth_log_dest_name(config.log_to_broker, config.log_to_stderr));
  rust_auth_log_startup_line(state->core, startup_log_line, startup_log_len);

  startup_log_len = snprintf(
      startup_log_line,
      sizeof(startup_log_line),
      "startup cache=%s auth_ttl=%d acl_ttl=%d auth_jitter=%d acl_jitter=%d refresh=%s shutdown_timeout_ms=%d",
      config.cache_enabled ? "enabled" : "disabled",
      config.auth_cache_seconds,
      config.acl_cache_seconds,
      config.auth_jitter_seconds,
      config.acl_jitter_seconds,
      config.cache_refresh ? "true" : "false",
      config.shutdown_timeout_ms);
  rust_auth_log_startup_line(state->core, startup_log_line, startup_log_len);

  /* Registration is ordered so cleanup can unwind in reverse order if the
   * second callback fails after the first one succeeded.
   */
  if (register_basic_auth) {
    rc = mosquitto_callback_register(identifier, MOSQ_EVT_BASIC_AUTH, rust_auth_basic_auth_callback, NULL, state);
    if (rc != MOSQ_ERR_SUCCESS) {
      rust_auth_core_log(state->core, RUST_AUTH_LOG_LEVEL_ERROR, "plugin", "failed to register basic auth callback");
      rust_auth_core_destroy(state->core);
      state->core = NULL;
      free(state);
      return rc;
    }

    state->basic_auth_registered = true;
  }

  if (register_acl) {
    rc = mosquitto_callback_register(identifier, MOSQ_EVT_ACL_CHECK, rust_auth_acl_callback, NULL, state);
    if (rc != MOSQ_ERR_SUCCESS) {
      rust_auth_core_log(state->core, RUST_AUTH_LOG_LEVEL_ERROR, "plugin", "failed to register acl callback");
      rust_auth_core_begin_shutdown(state->core);
      if (state->basic_auth_registered) {
        mosquitto_callback_unregister(identifier, MOSQ_EVT_BASIC_AUTH, rust_auth_basic_auth_callback, NULL);
        state->basic_auth_registered = false;
      }
      rust_auth_core_destroy(state->core);
      state->core = NULL;
      free(state);
      return rc;
    }

    state->acl_registered = true;
  }

  state->initialized = true;
  state->identifier = identifier;
  *user_data = state;

  return MOSQ_ERR_SUCCESS;
}

int mosquitto_plugin_cleanup(void *user_data, struct mosquitto_opt *options, int option_count)
{
  rust_auth_state *state = (rust_auth_state *)user_data;

  (void)options;

  if (option_count < 0) {
    return MOSQ_ERR_INVAL;
  }

  /* Lifetime guarantee: the broker calls mosquitto_plugin_cleanup only after
   * all listener threads have been stopped. In particular, the HTTP API
   * listener (Mosquitto 2.1.2, compiled in when WITH_HTTP_API is enabled)
   * dispatches auth/ACL callbacks from libmicrohttpd worker threads.
   * Mosquitto's shutdown sequence in mosquitto.c calls listeners__stop()
   * (which calls MHD_stop_daemon, a blocking call that joins all MHD worker
   * threads) before plugin__unload_all() invokes this function. The reload
   * path (plugin__handle_reload) only fires MOSQ_EVT_RELOAD callbacks and
   * never calls plugin_cleanup_v5, so it is also safe.
   *
   * This guarantee has been verified against the inspected/default Mosquitto
   * 2.1.2 release. Broader 2.1.x shutdown safety is not claimed without
   * separate source verification.
   *
   * This means no callback can be executing concurrently with this cleanup
   * function, so reading state->core and freeing state here is safe without
   * additional synchronization. The begin_shutdown / destroy_wait drain
   * mechanism in the Rust core is retained as defensive coverage; under
   * normal shutdown, active_callbacks is already zero by the time
   * destroy_wait runs.
   */
  if (state != NULL) {
    /* Mark the core as shutting down so any future callback admission (which
     * should not occur given the lifetime guarantee above) is rejected, then
     * unregister callbacks and destroy the core.
     */
    if (state->core != NULL) {
      rust_auth_core_log(state->core, RUST_AUTH_LOG_LEVEL_INFO, "plugin", "plugin cleanup begin");
      rust_auth_core_begin_shutdown(state->core);
    }

    /* Unregister callbacks so the broker's callback lists no longer reference
     * this plugin's state or callback functions.
     */
    if (state->acl_registered && state->identifier != NULL) {
      mosquitto_callback_unregister(state->identifier, MOSQ_EVT_ACL_CHECK, rust_auth_acl_callback, NULL);
      state->acl_registered = false;
    }

    if (state->basic_auth_registered && state->identifier != NULL) {
      mosquitto_callback_unregister(state->identifier, MOSQ_EVT_BASIC_AUTH, rust_auth_basic_auth_callback, NULL);
      state->basic_auth_registered = false;
    }

    state->initialized = false;
    if (state->core != NULL) {
      rust_auth_core_destroy(state->core);
    }
    state->core = NULL;
    state->identifier = NULL;
    free(state);
  }

  return MOSQ_ERR_SUCCESS;
}
