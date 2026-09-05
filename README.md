# mosquitto-rust-auth

Self-contained experimental Mosquitto auth plugin path with:
- C shim that keeps the Mosquitto v5 plugin ABI boundary.
- Rust core and backend implementations for `files`, `http`, and forward-only remote `jwt`.
- Internal cache interface with an in-memory Moka-backed auth and ACL decision cache.
- Official Mosquitto-based broker image output in this folder.

## Build

```sh
make
make test
make audit
```

Plain `make` builds the local plugin `.so`. On Debian and Ubuntu hosts it defaults to the matching GNU target triple for the local architecture, for example `x86_64-unknown-linux-gnu` or `aarch64-unknown-linux-gnu`. On Alpine hosts it defaults to musl. Override `MOSQUITTO_RUST_AUTH_TARGET_LIBC=musl` if you explicitly want Alpine-compatible output outside Docker.

Inspect the resolved local build target without compiling:

```sh
make build-config
```

`bash scripts/audit-rust-auth.sh` runs the repeatable Rust-focused static audit from this folder. It treats a small `unsafe` surface as intentional at the C ABI boundary and separates that expected inventory from test-only `unsafe` and unexpected production `unsafe`. The steady-state expectation is that production `unsafe` appears only in `src/lib.rs`, `src/config.rs`, and `src/ffi.rs`. The script still fails if it detects unexpected production `unsafe`, command execution, shell invocation, eval-like runtimes, or dynamic loading patterns in this crate.

If you are splitting this folder into its own repository, start with `docs/extraction-move-plan.md`. The future gRPC contract snapshot already lives under `proto/mosquitto/auth/v1/auth_plugin.proto`, with carry-forward notes in `docs/grpc-backend-carry-forward.md`.

## Docker Image

Build from this folder:

```sh
make docker-broker
```

The wrapped command is `docker build --target broker -t mosquitto-rust-auth:dev .`, so Docker continues to build the Alpine runtime image from the explicit musl-oriented broker stage.

To drive the same target through Podman instead of Docker:

```sh
make docker-broker CONTAINER_CLI=podman
```

For Podman and OCI-oriented local builds, use the top-level Dockerfile directly:

```sh
podman build --format oci --target broker -t mosquitto-rust-auth:dev .
```

The main broker Dockerfile keeps the cache-mounted build steps and uses fully qualified base images so `podman build` works without short-name registry prompts.

Run:

```sh
docker run --rm -p 1883:1883 mosquitto-rust-auth:dev
```

With Podman:

```sh
podman run --rm -p 1883:1883 mosquitto-rust-auth:dev
```

That default image is only the broker plus plugin binary, with the shipped default config rooted at `/mosquitto/config`. If you want to replace the broker configuration, mount your own config directory over `/mosquitto/config`.

For arm64 artifact export, `arm64/build-images.sh` now prefers Podman when available and writes OCI archives that can be loaded with either `podman load -i ...` or `docker load -i ...`.

For the self-contained files-backend proof image used by test flows, build the dedicated test Dockerfile:

```sh
make docker-files-test
```

The files test target includes a default files-backend config:
- user: `test_user`
- password: `test_password`
- read allow: `test/topic`
- explicit deny: `denied/topic`

The local compose harness and test Dockerfiles live under `docker-tests/` so the repository root stays focused on the main broker build and future example paths.

## Docker Test Matrix

The nested compose harness now covers these local scenarios:
- `plain`: files backend over plain MQTT.
- `broker-mqtt-tls`: files backend with MQTT over TLS on port `8883`.
- `broker-mtls-acl`: files backend in ACL-only registration mode with broker mTLS client auth on port `8883`.
- `broker-wss`: files backend with secure WebSockets on port `8884`.
- `http-plain`: native HTTP backend against a self-contained local backend fixture.
- `http-cache`: native HTTP backend with auth and ACL caching enabled, verified through repeated identical publishes.
- `jwt-plain`: remote JWT backend against the same local backend fixture.
- `jwt-cache`: remote JWT backend with auth and ACL caching enabled, verified through repeated identical publishes.

Run one scenario:

```sh
make scenario SCENARIO=plain
```

Run the whole local matrix:

```sh
make scenarios
```

The compose runner generates temporary broker TLS materials automatically for the secure broker scenarios. The underlying scripts still live under `docker-tests/` and `arm64/`; the Make targets are the primary entry points.

## Current Scope

Implemented:
- Lifecycle boundary and ABI bridge (`rust_auth_*`).
- Native `files` backend with bcrypt/argon2id password verification and ACL topic matching.
- Native `http` backend request/response parity modes (`status`, `text`, `json`; `json`/`form`; `POST`/`PUT`/`GET`).
- Remote `jwt` forward-only mode with bearer forwarding to remote HTTP endpoints.
- Internal synchronous cache interface with an in-memory Moka backend.
- In-memory cache with TTL, jitter, refresh-on-hit, and backend-managed expiry.

Pending for full parity:
- Backend TLS and backend mTLS compose scenarios for the HTTP and JWT paths.
- Arm64 scenario wrappers that mirror the expanded local docker test matrix.

## Supported Options

Mosquitto plugin options in `mosquitto.conf` use the `auth_opt_` prefix. The names below are the exact suffixes accepted by this crate, so `backends` is configured as `auth_opt_backends`, `cache` as `auth_opt_cache`, and `rust_auth_register` as `auth_opt_rust_auth_register`.

Preferred names are listed below. For cache, log, and backend-specific settings, the Rust core also accepts `rust_auth_`-prefixed compatibility aliases such as `auth_opt_rust_auth_http_host`, but the unprefixed form wins when both are present. `backends` must be `auth_opt_backends`, and the explicit runtime override keys remain `auth_opt_rust_auth_register`, `auth_opt_rust_auth_http_timeout_ms`, and `auth_opt_rust_auth_shutdown_timeout_ms`.

Boolean options are parsed per‑option. Cache‑related booleans (`cache`, `cache_refresh`, `cache_reset`) accept only the strict set `true|false|yes|no|on|off|1|0` and cause init failure on any other value. Backend TLS booleans (`http_with_tls`, `jwt_with_tls`, etc.) use a permissive parser that treats `true`, `1`, and `yes` (case‑insensitive) as enabled and every other value as disabled, without failing init.

### Common Runtime Options

| Suffix | Required | Notes |
| --- | --- | --- |
| `backends` | yes | Select exactly one backend. Accepted values: `files`, `http`, `jwt`, `jwt_remote`. Even though the option name is plural, the current parser rejects multiple backends. |
| `rust_auth_register` | no | Explicit callback registration override. Accepted values: `user`, `acl`, or `user,acl`. If unset, the shim derives registration from `<backend>_register` when present, otherwise it registers both callbacks. |
| `rust_auth_http_timeout_ms` | no | Global HTTP timeout fallback in milliseconds. Default `5000`. Valid range `1` through `60000`; invalid values fail plugin init. Used as the fallback for the native HTTP backend and the remote JWT backend when their per-backend timeout option is unset. |
| `rust_auth_shutdown_timeout_ms` | no | Cleanup timeout in milliseconds before shutdown stops waiting for in-flight callbacks. Default `1000`. Valid range `1` through `60000`; invalid values fail plugin init. |
| `log_level` | no | Default `info`. Accepted values: `debug`, `info`, `notice`, `warn`, `warning`, `error`, `err`. Unknown values fall back to `info`. |
| `log_dest` | no | Default `broker`. Accepted values: `broker`, `stderr`, `both`. Unknown values fall back to broker logging only and emit a startup warning. |
| `<backend>_register` | no | Optional per-backend registration mode, for example `auth_opt_files_register acl`. Accepted values: `user`, `acl`, `superuser`, or comma-separated combinations. `superuser` maps to ACL callback registration. |

### Cache Options

| Suffix | Required | Notes |
| --- | --- | --- |
| `cache` | no | Enables the in-memory auth and ACL decision cache. Default `false`. Accepted values (case-insensitive): `true`, `false`, `yes`, `no`, `on`, `off`, `1`, `0`. Any other non-empty value fails plugin init. |
| `cache_type` | no | Only the in-memory path is implemented. `redis` is rejected during init. Leave this unset for the supported in-memory cache behavior. |
| `auth_cache_seconds` | no | Auth decision TTL in seconds. Default `30`. Must be a non-negative integer. `0` disables storage for auth results. |
| `acl_cache_seconds` | no | ACL decision TTL in seconds. Default `30`. Must be a non-negative integer. `0` disables storage for ACL results. |
| `auth_jitter_seconds` | no | Optional auth TTL jitter in seconds. Default `0`. Must be non-negative and is clamped so it never exceeds `auth_cache_seconds`. |
| `acl_jitter_seconds` | no | Optional ACL TTL jitter in seconds. Default `0`. Must be non-negative and is clamped so it never exceeds `acl_cache_seconds`. |
| `cache_refresh` | no | Refreshes cache expiry on hit. Default `false`. Accepted values: same boolean set as `cache`. |
| `cache_reset` | no | Parsed for cache parity. The runtime already starts with an empty in-memory cache when the handle is created, so enabling this does not currently change persisted state across process start. Default `false`. Accepted values: same boolean set as `cache`. |
| `cache_sweep_minutes` | no | Deprecated compatibility option. The value is ignored; Moka eviction handles expiry internally. Supplying this option emits a startup warning. Any value is accepted without validation. |

Cache semantics:

- Granted and rejected auth decisions are cached. Internal error results are not cached.
- Auth-user and ACL entries have separate TTL and jitter settings.
- Expiration and maintenance are owned by the in-memory Moka backend.
- `cache_refresh` extends expiry when a cached hit is used.

### Files Backend

`auth_opt_backends files` selects the native files backend.

| Suffix | Required | Notes |
| --- | --- | --- |
| `files_password_path` | conditional | Path to the password file. Required when user authentication is enabled. |
| `files_acl_path` | conditional | Path to the ACL file. Required when ACL checks are enabled. |
| `files_hasher` | conditional | Required when `files_password_path` is set. Accepted values: `bcrypt`, `argon2id`. If user auth is not enabled, omitting this falls back to `bcrypt`. |
| `files_register` | no | Optional per-backend registration mode. Accepted values: `user`, `acl`, `superuser`, or comma-separated combinations. Choosing `user` without `files_password_path` fails init. |

Files backend notes:

- At least one of `files_password_path` or `files_acl_path` must be set.
- Legacy hasher keys are rejected: `files_hasher_algorithm`, `files_hasher_salt_encoding`, `hasher_algorithm`, and `hasher_salt_encoding`.
- `pbkdf2` is intentionally rejected for `files_hasher`.

Shipped examples: `docker-tests/conf.d/files.conf` and `docker-tests/conf.d/files-acl-only.conf`.

### HTTP Backend

`auth_opt_backends http` selects the native HTTP backend.

| Suffix | Required | Notes |
| --- | --- | --- |
| `http_host` | yes | Backend host name. |
| `http_port` | yes | Backend port. |
| `http_getuser_uri` | yes | User authentication endpoint path. |
| `http_aclcheck_uri` | yes | ACL check endpoint path. |
| `http_superuser_uri` | no | Optional superuser endpoint path. When set, the plugin checks it before the ACL endpoint. |
| `http_response_mode` | no | Default `status`. Accepted values: `status`, `text`, `json`. Unknown values fall back to `status`. |
| `http_params_mode` | no | Default `json`. Accepted values: `json`, `form`. Unknown values fall back to `json`. |
| `http_method` | no | Default `POST`. Accepted values: `POST`, `GET`, `PUT`. Unknown values fall back to `POST`. |
| `http_user_agent` | no | Optional override for the outbound `User-Agent`. The default is `mosquitto` or `mosquitto-<broker_version>` when the broker reports a version string. |
| `http_timeout` | no | Per-backend timeout in seconds. Valid range `1` through `600`. When unset or invalid, the backend falls back to `rust_auth_http_timeout_ms` converted to seconds. |
| `http_verify_peer` | no | Enables TLS peer verification for HTTPS requests. Default `false`. |
| `http_with_tls` | no | Uses HTTPS instead of HTTP. Default `false`. |

Shipped example: `docker-tests/conf.d/http.conf`.

HTTP and JWT remote backends now emit structured transport debug lines when `log_level` is `debug`, including operation label (`auth-user`, `superuser`, `auth-acl`), outbound request summary, encoded payload preview, HTTP status, parsed auth result, and latency.

### JWT Backend

`auth_opt_backends jwt` and `auth_opt_backends jwt_remote` both select the remote JWT backend.

| Suffix | Required | Notes |
| --- | --- | --- |
| `jwt_mode` | yes | Must be set to `remote`. Any other value fails init. |
| `jwt_host` | yes | Backend host name. |
| `jwt_port` | yes | Backend port. |
| `jwt_getuser_uri` | yes | User authentication endpoint path. |
| `jwt_aclcheck_uri` | yes | ACL check endpoint path. |
| `jwt_superuser_uri` | no | Optional superuser endpoint path. When set, the plugin checks it before the ACL endpoint. |
| `jwt_response_mode` | no | Default `status`. Accepted values: `status`, `text`, `json`. Unknown values fall back to `status`. |
| `jwt_params_mode` | no | Default `json`. Accepted values: `json`, `form`. Unknown values fall back to `json`. |
| `jwt_http_method` | no | Default `POST`. Accepted values: `POST`, `GET`, `PUT`. Unknown values fall back to `POST`. |
| `jwt_user_agent` | no | Optional override for the outbound `User-Agent`. The default is `mosquitto` or `mosquitto-<broker_version>`. |
| `jwt_http_timeout` | no | Per-backend timeout in seconds. Valid range `1` through `600`. When unset or invalid, the backend falls back to `rust_auth_http_timeout_ms` converted to seconds. |
| `jwt_verify_peer` | no | Enables TLS peer verification for HTTPS requests. Default `false`. |
| `jwt_with_tls` | no | Uses HTTPS instead of HTTP. Default `false`. |

JWT backend notes:

- The JWT backend forwards the Mosquitto credential as a bearer token to the remote service.
- Debug transport logs never print full bearer tokens. They log only a short prefix plus total token length.
- The runtime currently accepts both `jwt` and `jwt_remote` in `backends`, but the shipped example uses `jwt`.

Shipped example: `docker-tests/conf.d/jwt.conf`.

