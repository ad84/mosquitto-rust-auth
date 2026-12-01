# mosquitto-rust-auth

A Mosquitto 2.x authentication and authorization plugin written in Rust, with
a small C shim at the broker ABI boundary.

The plugin supports one backend per plugin instance:

- `files`: bcrypt or Argon2id password files and Mosquitto-style ACL files
- `http`: username/password and ACL decisions from an HTTP service
- `jwt`: bearer-token forwarding to an HTTP authorization service

Authentication and ACL decisions can be cached in memory with independent
TTLs. Backend failures fail closed.

## Why this exists

[mosquitto-go-auth](https://github.com/iegomez/mosquitto-go-auth) has been the
go-to auth plugin for Mosquitto, and it is now archived. I relied on it, and
rather than keep running an unmaintained plugin inside the broker, I wanted a
replacement covering the backends I actually use: password files, HTTP, and
JWT.

## How it was built

This project is also an experiment. I'm a Go and TypeScript developer, not a
Rust developer, and I wanted to see whether AI-assisted, test-driven
development could produce a security-sensitive, production-quality component in
a language I barely knew.

The approach:

- **Tests first.** Behaviour was pinned down with unit tests and a Docker
  integration matrix (plain, TLS, mTLS, WebSockets, cache, and each backend)
  before and during implementation, so correctness never depended on my Rust
  intuition.
- **Guardrails over trust.** `unsafe` is denied everywhere except the FFI
  boundary modules. Every unsafe operation carries a `// SAFETY:` justification,
  `make audit` runs rustfmt, Clippy with warnings denied, the tests, and an
  unsafe-code audit script, and release builds keep overflow checks on.
- **Code that explains itself.** Comments focus on *why*: ownership,
  concurrency, shutdown ordering, and what crosses the C boundary. A developer
  coming from Go or TypeScript can follow the design without already knowing
  Rust.
- **Run for real.** Earlier versions ran in a staging environment for nearly
  six months as a drop-in replacement for mosquitto-go-auth, until that setup
  moved to a managed MQTT broker.

## Status

The current version reworks configuration into its own standalone format
rather than mirroring mosquitto-go-auth's. It passes the full unit and
integration test suite, but unlike earlier versions it has not been run under
real-world load. Test it in your own environment before relying on it.

AI wrote much of the Rust. I set the design, the tests, the constraints, and
reviewed what went in. [`AGENTS.md`](AGENTS.md) holds the working rules the
coding agents followed.

## Build and test

The local build requires Rust, Zig, `cargo-zigbuild`, and Mosquitto development
headers.

```sh
make
make test
make audit
```

`make` produces a Mosquitto plugin shared object. The build selects a GNU target
on Debian/Ubuntu and a musl target on Alpine. To inspect the selected target:

```sh
make build-config
```

To build the Alpine broker image:

```sh
make docker-broker
docker run --rm -p 1883:1883 mosquitto-rust-auth:dev
```

Set `CONTAINER_CLI=podman` on the Make command to build with Podman. The image
contains the broker and plugin but no authentication backend configuration;
mount a Mosquitto configuration under `/mosquitto/config` before using it.

### Podman and MikroTik ARM64

Build an OCI-format ARM64 broker image with Podman:

```sh
make podman-build
podman image inspect mosquitto-rust-auth:arm64 \
  --format 'architecture={{.Architecture}} os={{.Os}}'
```

Override `PODMAN_IMAGE` to choose another local name. The target always builds
`linux/arm64`, matching ARM64 MikroTik routers that support OCI containers.

### Public multi-platform image

The publishing targets default to `docker.io/ad84/mosquitto-rust-auth` and read
the image version from the `[package]` version in `Cargo.toml`. Before the first
publish, create that Docker Hub repository as public and ensure Docker Desktop
is signed in to the `ad84` account.

Build the complete image index as a local OCI archive without publishing it:

```sh
make docker-multiarch
```

The archive is written to `target/mosquitto-rust-auth-<version>.oci.tar`. It
contains `linux/amd64`, `linux/arm64`, and `linux/arm/v6`. The official
Mosquitto image publishes 32-bit ARM as ARMv6; that image also runs on ARMv7
hardware.

After verifying the archive, publish the versioned tag and update `latest` in
one command:

```sh
make docker-publish
docker buildx imagetools inspect docker.io/ad84/mosquitto-rust-auth:latest
```

For version `0.1.1`, this pushes `ad84/mosquitto-rust-auth:0.1.1` and
`ad84/mosquitto-rust-auth:latest`. Override `DOCKERHUB_IMAGE`, `IMAGE_VERSION`,
`IMAGE_PLATFORMS`, `OCI_ARCHIVE`, or `VCS_REF` on the Make command when needed.
Publishing is deliberately manual and `make docker-multiarch` never pushes.

Pull the public image with either Docker or Podman:

```sh
docker pull ad84/mosquitto-rust-auth:latest
podman pull docker.io/ad84/mosquitto-rust-auth:latest
```

The published image does not contain authentication credentials or a selected
backend. Mount the required Mosquitto configuration and credential files under
`/mosquitto/config` before deployment.

## Minimal configuration

Mosquitto passes plugin settings with an `auth_opt_` prefix. The plugin accepts
only the options documented here; unknown options fail plugin initialization.

```conf
auth_plugin /mosquitto/mosquitto-rust-auth.so

auth_opt_backend files
auth_opt_files_password_path /etc/mosquitto/auth/passwords
auth_opt_files_acl_path /etc/mosquitto/auth/acls
auth_opt_files_hasher bcrypt
```

See the runnable configurations in [`docker-tests/conf.d`](docker-tests/conf.d)
and the self-contained files fixture in
[`test-assets/files-backend`](test-assets/files-backend).

## Common options

| Option suffix | Default | Description |
| --- | --- | --- |
| `backend` | required | One of `files`, `http`, or `jwt`. |
| `register` | `user,acl` | Broker callbacks to register: `user`, `acl`, or `user,acl`. |
| `http_timeout_ms` | `5000` | HTTP/JWT request timeout, from `1` to `60000` milliseconds. |
| `shutdown_timeout_ms` | `1000` | Maximum callback drain time during shutdown, from `1` to `60000` milliseconds. |
| `log_level` | `info` | `debug`, `info`, `notice`, `warn`, `warning`, `error`, or `err`. |
| `log_dest` | `broker` | `broker`, `stderr`, or `both`. |

Boolean values accept `true`, `false`, `yes`, `no`, `on`, `off`, `1`, and `0`
(case-insensitive).

## Cache options

The cache is process-local and starts empty whenever the plugin starts. Moka
handles expiration internally; there is no cache type, reset, or sweep setting.

| Option suffix | Default | Description |
| --- | --- | --- |
| `cache` | `false` | Enable auth and ACL decision caching. |
| `auth_cache_seconds` | `30` | Authentication result TTL; `0` disables auth result storage. |
| `acl_cache_seconds` | `30` | ACL result TTL; `0` disables ACL result storage. |
| `auth_jitter_seconds` | `0` | Authentication TTL jitter, clamped to its TTL. |
| `acl_jitter_seconds` | `0` | ACL TTL jitter, clamped to its TTL. |
| `cache_refresh` | `false` | Extend an entry's expiry when it is read. |

Granted and rejected decisions are cached. Internal errors are never cached.
Each cache bucket is limited to 65,536 entries.

## Files backend

```conf
auth_opt_backend files
auth_opt_files_password_path /etc/mosquitto/auth/passwords
auth_opt_files_acl_path /etc/mosquitto/auth/acls
auth_opt_files_hasher argon2id
```

| Option suffix | Required | Description |
| --- | --- | --- |
| `files_password_path` | for user auth | Mosquitto password file path. |
| `files_acl_path` | for ACL checks | Mosquitto ACL file path. |
| `files_hasher` | with a password file | `bcrypt` or `argon2id`. |

At least one file path is required. Use `auth_opt_register acl` for an ACL-only
instance. Password and ACL files are loaded at startup; restart the broker after
changing them.

## HTTP backend

```conf
auth_opt_backend http
auth_opt_http_host auth-service
auth_opt_http_port 8080
auth_opt_http_getuser_uri /auth/user
auth_opt_http_aclcheck_uri /auth/acl
auth_opt_http_response_mode json
auth_opt_http_params_mode json
auth_opt_http_method POST
```

| Option suffix | Default | Description |
| --- | --- | --- |
| `http_host` | required | Service host name. |
| `http_port` | required | Service port. |
| `http_getuser_uri` | required | User authentication endpoint path. |
| `http_aclcheck_uri` | required | ACL endpoint path. |
| `http_superuser_uri` | unset | Optional endpoint checked before the ACL endpoint. |
| `http_response_mode` | `status` | `status`, `text`, or `json`. |
| `http_params_mode` | `json` | `json` or `form`. |
| `http_method` | `POST` | `POST`, `GET`, or `PUT`. |
| `http_user_agent` | broker-derived | Outbound User-Agent override. |
| `http_with_tls` | `false` | Use HTTPS. |
| `http_verify_peer` | `false` | Verify the HTTPS peer certificate. |

For production HTTPS, enable both `http_with_tls` and `http_verify_peer`.

### HTTP request parameters

`http_params_mode` controls how callback parameters are encoded in the request
body:

- `json` sends `Content-Type: application/json`. The ACL `acc` field is a JSON
  number; all other fields are strings.
- `form` sends `Content-Type: application/x-www-form-urlencoded`. Values are
  percent-encoded. Form mode supports `POST` and `PUT`; using it with `GET`
  fails the authorization request closed.

The selected `http_method` is used for every HTTP endpoint. JSON bodies are
also sent with `GET`, although `POST` is the recommended choice unless the
service explicitly accepts GET request bodies.

User authentication sends:

```json
{
  "username": "alice",
  "password": "secret",
  "clientid": "device-01"
}
```

The equivalent form body is:

```text
username=alice&password=secret&clientid=device-01
```

An ACL check sends the username, client ID, topic, and Mosquitto access value:

```json
{
  "username": "alice",
  "clientid": "device-01",
  "topic": "sensors/temperature",
  "acc": 2
}
```

Common `acc` values are `1` for read, `2` for write, `3` for read/write, and `4`
for subscribe.

### HTTP responses

`http_response_mode` controls how a successful HTTP response is interpreted:

- `status`: any `2xx` response grants access; its body is ignored.
- `text`: a `2xx` response grants access only when its complete body is exactly
  `ok` (lowercase, with no whitespace or newline).
- `json`: a `2xx` response must contain a top-level boolean `ok`, such as
  `{"ok":true}` to grant or `{"ok":false}` to reject.

For every response mode, `3xx` and `4xx` responses reject access. A `5xx`
response, transport failure, unreadable body, malformed JSON, or missing JSON
`ok` field is treated as a backend error and fails closed.

### HTTP User-Agent and superuser checks

`http_user_agent` sets the HTTP `User-Agent` header on every auth, superuser,
and ACL request. If it is unset, the plugin uses `mosquitto-<broker-version>`
when the broker version is available, otherwise `mosquitto`. Control characters
are removed from configured values; an empty value falls back to the default.
For example, `auth_opt_http_user_agent edge-broker/1.0` sends
`User-Agent: edge-broker/1.0`.

When `http_superuser_uri` is configured, each ACL check first sends that
endpoint the username only:

```json
{"username":"alice"}
```

A granted superuser response grants the ACL request immediately. A normal
rejection continues to `http_aclcheck_uri`; a backend error stops processing
and denies access. The superuser endpoint uses the same method, parameter mode,
response mode, TLS settings, timeout, and User-Agent as the other HTTP
endpoints.

## JWT backend

The MQTT username is treated as a bearer token and forwarded to the configured
service. Full tokens are never written to debug logs.

```conf
auth_opt_backend jwt
auth_opt_jwt_host auth-service
auth_opt_jwt_port 8080
auth_opt_jwt_getuser_uri /jwt/user
auth_opt_jwt_aclcheck_uri /jwt/acl
auth_opt_jwt_response_mode json
auth_opt_jwt_params_mode json
auth_opt_jwt_method POST
```

| Option suffix | Default | Description |
| --- | --- | --- |
| `jwt_host` | required | Service host name. |
| `jwt_port` | required | Service port. |
| `jwt_getuser_uri` | required | Token authentication endpoint path. |
| `jwt_aclcheck_uri` | required | ACL endpoint path. |
| `jwt_superuser_uri` | unset | Optional endpoint checked before the ACL endpoint. |
| `jwt_response_mode` | `status` | `status`, `text`, or `json`. |
| `jwt_params_mode` | `json` | `json` or `form`. |
| `jwt_method` | `POST` | `POST`, `GET`, or `PUT`. |
| `jwt_user_agent` | broker-derived | Outbound User-Agent override. |
| `jwt_with_tls` | `false` | Use HTTPS. |
| `jwt_verify_peer` | `false` | Verify the HTTPS peer certificate. |

For production HTTPS, enable both `jwt_with_tls` and `jwt_verify_peer`.

### JWT requests and responses

The JWT backend reads the bearer token from the MQTT username. The MQTT
password is ignored. Every backend request includes:

```http
Authorization: Bearer eyJhbGciOi...
```

Authentication sends no parameters, so its JSON body is `null`. An ACL check
sends only the client ID, topic, and access value because identity comes from
the bearer token:

```json
{
  "clientid": "device-01",
  "topic": "sensors/temperature",
  "acc": 2
}
```

In form mode the ACL body is:

```text
clientid=device-01&topic=sensors%2Ftemperature&acc=2
```

`jwt_params_mode` and `jwt_response_mode` otherwise behave exactly like their
HTTP equivalents described above. In particular, form mode requires `POST` or
`PUT`, while JSON mode can be used with `POST`, `PUT`, or `GET`.

`jwt_user_agent` sets the ordinary HTTP `User-Agent` header; it is not part of
the JWT and does not replace the `Authorization` header. It is useful when the
authorization service uses the User-Agent for routing, metrics, or identifying
this Mosquitto client. The default and sanitization behavior are the same as
`http_user_agent`. For example, `auth_opt_jwt_user_agent mqtt-jwt-client/1.0`
sends `User-Agent: mqtt-jwt-client/1.0` alongside the bearer header.

When `jwt_superuser_uri` is configured, it receives the bearer header and no
parameters (`null` in JSON mode). A grant short-circuits the ACL check, a reject
continues to `jwt_aclcheck_uri`, and an error denies access. It shares the JWT
backend's method, parameter mode, response mode, TLS settings, timeout, and
User-Agent.

## Integration tests

Run one Docker scenario or the complete matrix:

```sh
make scenario SCENARIO=plain
make scenarios
```

The matrix covers files, HTTP, JWT, caching, broker TLS/mTLS, WebSockets,
backend TLS, and fail-closed backend errors. Test certificates are generated in
a temporary directory by the scenario runner.

For a manual HTTP-backend demo with Node-RED:

```sh
make playground
```

More usage details are in [`playground/README.md`](playground/README.md).

## Security notes

- The C ABI and raw-pointer surface is limited to `src/lib.rs`, `src/config.rs`,
  and `src/ffi.rs`; `make audit` enforces that boundary.
- Backend errors and malformed responses deny access.
- Passwords are hashed before they are included in cache keys.
- Debug logging redacts bearer tokens, but it can include request metadata and
  payload previews. Use `info` or a higher level in production.

## License

Released under the [MIT License](LICENSE).
