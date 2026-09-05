# C Plugin Audit Findings

Source: review agent audit of `c-shim/plugin.c` and related files.

Last updated: 2026-07-11.

## Status Summary

| ID | Severity | Status | Title |
|----|----------|--------|-------|
| C-1 | High | Closed | Use-after-free race on `state->core` during shutdown |
| C-2 | Low | Closed | `mosquitto_plugin_set_info` called after callbacks are registered |
| C-3 | Low | Closed | `strtol` does not check `errno` for `ERANGE` |
| C-4 | Low | Closed | Init error path missing ACL callback unregister |
| C-5 | Low | Closed | Unsupported boolean values silently become `false` |
| C-6 | Low | Closed | `cache_sweep_minutes` parsed and validated but never used |
| C-7 | Low | Closed | Startup log lines silently dropped on truncation |
| C-8 | Low | Closed | `option_count` not validated for negative values in `rust_auth_find_opt` |
| C-9 | Low | Closed | `rust_auth_core_set_log_callback` declared in FFI but never called from C |

## C-1 — Use-after-free race on `state->core` during shutdown

- Severity: High
- Category: Memory safety / Concurrency
- File: `c-shim/plugin.c:667-680`, `c-shim/plugin.c:710-725`, `c-shim/plugin.c:915-944`
- Status: **Closed — not exploitable in the inspected/default Mosquitto 2.1.2
  release.** The broker joins all MHD worker threads (`listeners__stop()` →
  `MHD_stop_daemon`) before `plugin__unload_all()` calls our cleanup, so no
  callback can be executing concurrently with cleanup. Full analysis in
  `docs/c1-refcount-shutdown-fix.md`.

  **Watch item:** This guarantee depends on Mosquitto's internal shutdown
  ordering. A future broker release that changes the listener-stop /
  plugin-unload sequence could reintroduce the race. Re-audit when upgrading
  the target Mosquitto version.

## C-2 — `mosquitto_plugin_set_info` called after callbacks are registered

- Severity: Low (observability)
- Category: Adherence to mosquitto plugin API contract
- File: `c-shim/plugin.c:897-901`

`mosquitto_plugin_set_info(identifier, config.plugin_name, NULL)` is called at
line 901, after callbacks are registered (lines 867, 880) and `*user_data =
state` (line 899). The Mosquitto v5 plugin API expects
`mosquitto_plugin_set_info` to be called early in `mosquitto_plugin_init`,
before registering callbacks. Calling it early provides named
callback-registration log messages (the broker can associate the plugin
identifier with the configured name) and plugin-version reporting in the
broker's startup log. Additionally, the version string is passed as `NULL`
(third argument), so Mosquitto cannot report the plugin version.

Recommended fix: Move `mosquitto_plugin_set_info` to immediately after core
creation and before callback registration. Pass a non-null version string
from `rust_auth_core_version()`.

Resolution: Moved `mosquitto_plugin_set_info(identifier, config.plugin_name,
plugin_version)` to immediately after `rust_auth_core_create` and before
callback registration. The return code is checked; on failure the core and
state are unwound. The broker now logs `Plugin mosquitto-rust-auth version
0.1.1 loaded.` and named callback-registration messages during startup.

## C-3 — `strtol` does not check `errno` for `ERANGE`

- Severity: Low (standards compliance)
- Category: Correctness / Error handling
- File: `c-shim/plugin.c:342-348`, `c-shim/plugin.c:369-375`

Both `rust_auth_parse_nonnegative_int` (line 342) and
`rust_auth_parse_timeout_ms` (line 369) call `strtol()` but do not check
`errno == ERANGE`. On overflow, `strtol` returns `LONG_MAX`/`LONG_MIN` and sets
`errno`. The subsequent range checks (`> 65535`, `> 60000`, `< 0`) happen to
catch these overflow values, so the behavior is correct in practice. CERT C
ERR34-C recommends checking `errno`.

Recommended fix: Set `errno = 0;` before each `strtol` call and check `errno ==
ERANGE` after. Defense-in-depth.

Resolution: Added `#include <errno.h>`, set `errno = 0` before both `strtol`
calls, and added `errno == ERANGE` checks before the existing syntax and
bounds checks in both `rust_auth_parse_nonnegative_int` and
`rust_auth_parse_timeout_ms`.

## C-4 — Init error path missing ACL callback unregister

- Severity: Low
- Category: Correctness / Resource management
- File: `c-shim/plugin.c:879-895`
- Status: **Closed — not locally actionable.**

  - Mosquitto may partially mutate callback lists before registration fails.
  - Its public unregister API cannot reliably repair the allocation-failure
    case because the ownership record may already be removed.
  - Failed plugin initialization aborts startup before listeners start, and
    broker cleanup removes normally tracked callbacks.
  - Adding a misleading "defensive unregister" for the failed event would
    suggest a safety guarantee that does not exist.

## C-5 — Unsupported boolean values silently become `false`

- Severity: Low
- Category: Correctness / Compatibility
- File: `c-shim/plugin.c:461-468`

`rust_auth_opt_true` accepts only `"true"`, `"1"`, and `"yes"`. Any other
non-empty value (including `"false"`, `"0"`, `"no"`, `"on"`, `"off"`) silently
evaluates to `false`. A user setting `cache on` would silently get
`cache_enabled = false`, which is a surprising failure mode for a security
plugin (caching would be disabled, potentially increasing backend load).

Recommended fix: Replace `rust_auth_opt_true` with a strict three-state parser
that accepts case-insensitive `true`/`false`, `yes`/`no`, `on`/`off`, and
exact `1`/`0`. Treat an absent or empty option as the existing default
(`false`). Reject every other non-empty value with `MOSQ_ERR_INVAL` and a clear
broker log naming the canonical option.

Resolution: Replaced `rust_auth_opt_true` with `rust_auth_parse_bool` that
accepts `true`/`false`, `yes`/`no`, `on`/`off`, and `1`/`0` (case-insensitive
for words). Absent/empty values default to `false`. Any other non-empty value
returns `MOSQ_ERR_INVAL` with a broker log naming the option and listing
accepted values. Applied consistently to `cache`, `cache_refresh`, and
`cache_reset`.

## C-6 — `cache_sweep_minutes` is parsed and validated but never used

- Severity: Low
- Category: Dead code / Maintainability
- File: `c-shim/plugin.c:544-555`, `src/core.rs:254-258`

The C shim parses `cache_sweep_minutes` (lines 544-555) with a range check of
5-120, stores it in `config.cache_sweep_minutes`, and passes it to Rust. The
Rust side (`src/core.rs:254-258`) logs that it's "no longer used; Moka
eviction policy handles expired entry removal internally." The config field
is marked `#[allow(dead_code)]` in `src/config.rs:48`. This dead validation can
cause plugin init to fail for a user who sets `cache_sweep_minutes 3` even
though the value has no effect.

Resolution: Removed `cache_sweep_minutes` from the C struct (`core_bridge.h`),
C parsing (`plugin.c`), FFI struct (`ffi.rs`), and parsed config (`config.rs`).
The Rust core now detects the option's presence through the raw option map
(via `RustAuthConfig::option("cache_sweep_minutes")`) and emits a WARNING-level
deprecation message only when either `cache_sweep_minutes` or
`rust_auth_cache_sweep_minutes` is supplied. Any value is accepted without
validation.

## C-7 — Startup log lines silently dropped on truncation

- Severity: Low
- Category: Observability
- File: `c-shim/plugin.c:825-861`

Three `snprintf` calls into `startup_log_line[256]` (lines 825, 836, 848)
check `startup_log_len > 0 && (size_t)startup_log_len <
sizeof(startup_log_line)` before logging. If any line would exceed 255
characters (e.g., a very long plugin version string or backend name), the log
line is silently suppressed. No fallback or truncation notice is emitted.

Recommended fix: Replace the three inline checks with one helper: log normally
when formatting fits; on truncation, terminate the buffer with `...` and still
emit it; on formatting failure, emit a fixed warning.

Resolution: Replaced the three inline truncation checks with a single
`rust_auth_log_startup_line` helper. On formatting failure (`len < 0`), it
emits a fixed warning. On truncation (`len >= 256`), it overwrites the last
three bytes with `"..."` and NUL-terminates before emitting. Normal fits are
emitted as-is.

## C-8 — `option_count` not validated for negative values in `rust_auth_find_opt`

- Severity: Low
- Category: Defensive programming
- File: `c-shim/plugin.c:444-459`

`rust_auth_find_opt` checks `options == NULL || key == NULL` but does not
check `option_count < 0`. The loop `for (i = 0; i < option_count; i++)` would
simply not execute for a negative count, so this is safe in practice. All
callers validate `option_count >= 0` before calling, but defense-in-depth
would add the check here.

Recommended fix: Add `option_count < 0` to the guard at line 448.

Resolution: Added `option_count < 0` to the guard in `rust_auth_find_opt`.

## C-9 — `rust_auth_core_set_log_callback` declared in FFI but never called from C

- Severity: Low
- Category: Dead code
- File: `c-shim/core_bridge.h:106-109`, `src/lib.rs:143-155`

`rust_auth_core_set_log_callback` is declared in `core_bridge.h` and
implemented in `src/lib.rs`, but the C shim never calls it. The log callback
is set once via `config.log_callback` before `rust_auth_core_create` (line
806). This is not a bug, but the exported FFI symbol increases the unsafe
surface unnecessarily.

Recommended fix: Remove the exported symbol and its C declaration. Keep any
callback-replacement helper needed exclusively by Rust tests behind
`#[cfg(test)]`.

Resolution: Removed the `rust_auth_core_set_log_callback` export from
`src/lib.rs` and its declaration from `c-shim/core_bridge.h`. The
`RustAuthCoreHandle::set_log_callback` method and the `LogSink::set` /
`CoreLogger::set_log_callback` helpers are retained behind `#[cfg(test)]` for
use by Rust unit tests.

## Positive Observations

The following practices were noted as well done during the audit:

1. **Fail-closed auth decisions** (`plugin.c:627-657`): Both
   `rust_auth_map_auth_result` and `rust_auth_map_acl_result` use `default:`
   to return denial for unknown enum values.

2. **Format string safety** (`plugin.c:441`):
   `mosquitto_log_printf(level, "%s", message)` uses `%s` format, preventing
   format string injection from user-controlled log messages.

3. **NUL-sanitization in Rust logger** (`src/core.rs:153`):
   `replace('\0', " ")` prevents C-string truncation attacks before forwarding
   to `mosquitto_log_printf` or `eprintln`.

4. **Password hashing in cache keys** (`src/core.rs:518-532`): The auth-user
   cache key hashes the password with SHA-256 before including it in the cache
   key, preventing password preimage exposure in memory or diagnostics.

5. **Bounded shutdown wait** (`src/core.rs:371-390`): `destroy_wait` uses a
   deadline with `wait_timeout`, preventing indefinite hangs if a callback is
   stuck.

6. **Balanced enter/leave in all callback paths**: Both callbacks correctly
   call `leave_callback` only when `enter_callback` succeeded, including the
   `ed->topic == NULL` early-exit path in the ACL callback
   (`plugin.c:727-731`).

7. **Strict register token parsing** (`plugin.c:180-219`): Unknown tokens
   cause init failure rather than being silently ignored, preventing
   misconfiguration.

8. **`snprintf` truncation checks throughout**: All `snprintf` calls check
   return values for `< 0` or `>= buffer_size` and handle the error
   appropriately.

9. **Panic safety at FFI boundary** (`src/lib.rs:71-85`):
   `ffi_catch_or`/`ffi_catch_void` wrap all exported functions in
   `catch_unwind`, preventing Rust panics from unwinding into C (which is UB).

10. **Memory cleanup in all init error paths** (`plugin.c:778-895`): Every
    error path in `mosquitto_plugin_init` correctly frees plugin-owned
    allocations in reverse order.
