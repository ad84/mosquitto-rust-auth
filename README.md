# mosquitto-rust-auth

An authentication and authorization plugin for
[Mosquitto](https://mosquitto.org/) 2.x. A small C layer implements
Mosquitto's current (v5) plugin API, and the authentication logic itself is
written in Rust.

It checks MQTT logins and topic access against one of three backends:

- **files**: a password file (bcrypt or Argon2id) and a Mosquitto-style ACL file
- **http**: your own HTTP service decides each login and topic check
- **jwt**: the MQTT username carries a bearer token, forwarded to your HTTP
  service for each decision

Decisions can be cached in memory. Any backend error denies access.

## Why this exists

[mosquitto-go-auth](https://github.com/iegomez/mosquitto-go-auth) was the
go-to auth plugin for Mosquitto, and it is now archived. I depended on it, and
I didn't want to keep an unmaintained plugin running inside the broker, so I
built a replacement for the backends I actually use: password files, HTTP, and
JWT.

It is not a drop-in replacement. mosquitto-go-auth uses Mosquitto's older v4
auth plugin interface and runs a Go runtime inside the broker. This plugin is
built on the v5 API instead. Option names are similar, but the configuration is
its own format, and unknown options stop the broker at startup rather than
being silently ignored.

## How it works

The plugin is one shared object (`mosquitto-rust-auth.so`) built from two
layers:

- **C shim** ([`c-shim/`](c-shim)): implements the Mosquitto v5 plugin entry
  points (`mosquitto_plugin_version`, `mosquitto_plugin_init`,
  `mosquitto_plugin_cleanup`). It parses the plugin options, registers for the
  broker's `MOSQ_EVT_BASIC_AUTH` and `MOSQ_EVT_ACL_CHECK` events, and passes
  each event into Rust. It also blocks new checks once shutdown begins, so the
  Rust core is never freed while a check is still running. Keeping this layer
  in C means the broker ABI is used exactly as Mosquitto's own headers define
  it.
- **Rust core** ([`src/`](src)): the backends, decision cache, HTTP client, and
  password hashing. It sits behind a narrow C interface
  ([`core_bridge.h`](c-shim/core_bridge.h)), and that boundary is the only
  place `unsafe` Rust is allowed.

Mosquitto calls into C, C calls into Rust, and Rust returns grant, deny, or
error, which C translates back into a Mosquitto result code.

## Status

Early, but tested. Builds target Mosquitto 2.1.2, which is also the version
the shutdown handling has been checked against. The full unit and Docker
integration suites pass, covering every backend, caching, broker TLS and mTLS,
WebSockets, and backend failures. Earlier versions ran in a staging environment
for nearly six months as a replacement for mosquitto-go-auth. The current
version has not yet run under real-world load, so test it in your own
environment before relying on it.

## Quick start (Docker)

The image is the official `eclipse-mosquitto` Alpine image with the plugin
installed at `/mosquitto/mosquitto-rust-auth.so`. Its
[`mosquitto.conf`](docker/mosquitto.conf) disables anonymous access and loads
every file in `/mosquitto/config/conf.d`, so you only need to supply the plugin
configuration.

Create `conf.d/auth.conf`:

```conf
plugin /mosquitto/mosquitto-rust-auth.so

plugin_opt_backend files
plugin_opt_files_hasher bcrypt
plugin_opt_files_password_path /mosquitto/config/auth/passwords
plugin_opt_files_acl_path /mosquitto/config/auth/acls
```

Create a user (`htpasswd` is in the `apache2-utils` / `httpd-tools` package):

```sh
mkdir -p auth
htpasswd -nbBC 12 alice 'a-strong-password' > auth/passwords
```

Create `auth/acls`:

```text
user alice
topic readwrite sensors/#
```

Run the broker:

```sh
docker run --rm -p 1883:1883 \
  -v "$PWD/conf.d:/mosquitto/config/conf.d:ro" \
  -v "$PWD/auth:/mosquitto/config/auth:ro" \
  ad84/mosquitto-rust-auth:latest
```

Images are built for `linux/amd64`, `linux/arm64`, and `linux/arm/v6`. To build
the image yourself, run `make docker-broker`. See
[docs/container-images.md](docs/container-images.md) for multi-platform and
Podman builds.

## Using the plugin with an existing Mosquitto

Build the shared object from source. You need:

- Rust 1.95 or newer
- [Zig](https://ziglang.org/) and `cargo-zigbuild`
  (`cargo install --locked cargo-zigbuild`)
- cJSON headers (`libcjson-dev` on Debian/Ubuntu, `cjson-dev` on Alpine)
- `wget` or `curl`, to fetch the Mosquitto headers

```sh
make
```

The plugin is written to
`target/<rust-target>/release/mosquitto-rust-auth.so`. Run `make build-config`
to see the exact target and path without building. The build targets glibc on
most Linux hosts and musl on Alpine. Set `MOSQUITTO_RUST_AUTH_TARGET_LIBC=musl`
or `gnu` to override this.

Copy the `.so` onto the broker host and load it with a `plugin` line.

## Configuration

Load the plugin with `plugin <path>` and set each option below as
`plugin_opt_<name> <value>`. The legacy `auth_plugin` / `auth_opt_<name>` form
also works. Each plugin instance uses exactly one backend.

### General

| Option | Default | Description |
| --- | --- | --- |
| `backend` | required | `files`, `http`, or `jwt`. |
| `register` | `user,acl` | Which checks this plugin handles: `user`, `acl`, or `user,acl`. |
| `http_timeout_ms` | `5000` | HTTP and JWT request timeout, `1` to `60000`. |
| `shutdown_timeout_ms` | `1000` | Time to let in-flight checks finish at shutdown, `1` to `60000`. |
| `log_level` | `info` | `debug`, `info`, `notice`, `warn`, or `error`. |
| `log_dest` | `broker` | `broker`, `stderr`, or `both`. |

Booleans accept `true`/`false`, `yes`/`no`, `on`/`off`, or `1`/`0`.

### Caching

The cache lives in memory and starts empty each time the broker starts.

| Option | Default | Description |
| --- | --- | --- |
| `cache` | `false` | Cache login and ACL decisions. |
| `auth_cache_seconds` | `30` | How long to keep a login decision. `0` disables login caching. |
| `acl_cache_seconds` | `30` | How long to keep an ACL decision. `0` disables ACL caching. |
| `auth_jitter_seconds` | `0` | Random extra lifetime per login entry, capped at its TTL. |
| `acl_jitter_seconds` | `0` | Random extra lifetime per ACL entry, capped at its TTL. |
| `cache_refresh` | `false` | Reset an entry's expiry each time it is used. |

Both grants and denials are cached; backend errors never are. Each cache holds
up to 65,536 entries.

### Files backend

```conf
plugin_opt_backend files
plugin_opt_files_hasher argon2id
plugin_opt_files_password_path /etc/mosquitto/auth/passwords
plugin_opt_files_acl_path /etc/mosquitto/auth/acls
```

| Option | Description |
| --- | --- |
| `files_password_path` | Password file. Needed to check logins. |
| `files_acl_path` | ACL file. Needed to check topic access. |
| `files_hasher` | `bcrypt` or `argon2id`. Required with a password file. |

At least one of the two files is required. Without an ACL file every topic is
allowed. Without a password file, set `plugin_opt_register acl` so another
mechanism (such as broker mTLS) handles logins. Both files are read at startup;
restart the broker after changing them.

**Password file.** One `username:hash` line per user. `#` starts a comment.

- bcrypt: `htpasswd -nbBC 12 alice 'password'`
- Argon2id: a PHC string such as `$argon2id$v=19$m=19456,t=2,p=1$...`, for
  example from `echo -n 'password' | argon2 "$(openssl rand -hex 16)" -id -e`

Hashes from `mosquitto_passwd` (`$7$`, PBKDF2) are **not** supported.

**ACL file.** Mosquitto's `acl_file` syntax:

```text
# Global rules apply to everyone
topic read public/#
pattern readwrite devices/%u/#

user alice
topic readwrite sensors/#
topic deny sensors/secret
```

- `topic [read|write|readwrite|subscribe|deny] <topic>`: access is `readwrite`
  if omitted. Rules before the first `user` line are global.
- `user <name>`: the following `topic` rules apply only to that user.
- `pattern [access] <topic>`: always global; `%u` becomes the username and `%c`
  the client ID.
- A matching `deny` always wins. A user's own rules are checked first, then the
  global rules. Anything not granted is denied.
- `read` also allows subscribing, except to a bare `#`.
- `pattern` rules never match a username or client ID that contains `+` or
  `#`.

### HTTP backend

```conf
plugin_opt_backend http
plugin_opt_http_host auth-service
plugin_opt_http_port 8080
plugin_opt_http_getuser_uri /auth/user
plugin_opt_http_aclcheck_uri /auth/acl
plugin_opt_http_response_mode json
```

| Option | Default | Description |
| --- | --- | --- |
| `http_host` | required | Service host name. |
| `http_port` | required | Service port. |
| `http_getuser_uri` | required | Login check path. |
| `http_aclcheck_uri` | required | ACL check path. |
| `http_superuser_uri` | unset | Optional path checked before each ACL check. |
| `http_response_mode` | `status` | `status`, `text`, or `json` (see below). |
| `http_params_mode` | `json` | Request body format: `json` or `form`. |
| `http_method` | `POST` | `POST`, `PUT`, or `GET`. |
| `http_user_agent` | `mosquitto-<version>` | `User-Agent` header value. |
| `http_with_tls` | `false` | Use HTTPS. |
| `http_verify_peer` | `false` | Verify the service's TLS certificate. |

> **Outside a test setup, set `http_with_tls` and `http_verify_peer` together.**
> `http_verify_peer` is off by default, so HTTPS on its own does not check who
> you are talking to.

**Requests.** A login check sends:

```json
{"username": "alice", "password": "secret", "clientid": "device-01"}
```

An ACL check sends:

```json
{"username": "alice", "clientid": "device-01", "topic": "sensors/temp", "acc": 2}
```

`acc` is the Mosquitto access type: `1` read, `2` write, `4` subscribe.
In `form` mode the same fields are sent URL-encoded
(`username=alice&password=secret&clientid=device-01`). Form mode needs `POST`
or `PUT`.

**Responses.** For a `2xx` response:

- `status`: access is granted. The body is ignored.
- `text`: access is granted only if the body is exactly `ok`.
- `json`: the body must be `{"ok": true}` (grant) or `{"ok": false}` (deny).

A `3xx` or `4xx` response denies access. A `5xx`, timeout, connection failure,
unreadable body, or JSON without a boolean `ok` is a backend error, which also
denies access but is never cached.

**Superusers.** If `plugin_opt_http_superuser_uri` is set, every ACL check first
sends `{"username": "alice"}` to it. A grant allows the request straight away; a
denial falls through to the normal ACL check.

### JWT backend

Clients send a token as their MQTT username; the password is ignored. The
plugin does not validate the token itself. It forwards it as
`Authorization: Bearer <token>` to your service, which makes the decision.
Tokens are never written to the logs.

```conf
plugin_opt_backend jwt
plugin_opt_jwt_host auth-service
plugin_opt_jwt_port 8080
plugin_opt_jwt_getuser_uri /jwt/user
plugin_opt_jwt_aclcheck_uri /jwt/acl
plugin_opt_jwt_response_mode json
```

The options match the HTTP backend's, with `jwt_` in place of `http_`:
`jwt_host`, `jwt_port`, `jwt_getuser_uri`, `jwt_aclcheck_uri`,
`jwt_superuser_uri`, `jwt_response_mode`, `jwt_params_mode`, `jwt_method`,
`jwt_user_agent`, `jwt_with_tls`, and `jwt_verify_peer`. Defaults and response
handling are the same, and so is the TLS warning.

What differs is the request body, because identity comes from the token:

- Login and superuser checks send no fields (a `null` body in JSON mode).
- ACL checks send only `clientid`, `topic`, and `acc`.

More examples are in [`docker-tests/conf.d`](docker-tests/conf.d).

## Security

- Failures deny access: backend errors, timeouts, and malformed responses.
  Invalid configuration stops the broker from starting.
- Passwords are hashed before they are used as cache keys.
- `debug` logging can include request details. Use `info` or above in
  production.
- `unsafe` Rust is confined to the C boundary (`src/lib.rs`, `src/config.rs`,
  `src/ffi.rs`), and `make audit` enforces it.

Please report vulnerabilities privately through
[GitHub security advisories](https://github.com/ad84/mosquitto-rust-auth/security/advisories/new)
rather than in a public issue.

## How it was built

This project is also an experiment. I work mostly in Go and TypeScript these
days. C isn't new to me: I spent a long stretch writing embedded C for ARM and
C51, so the C shim and the ABI boundary were built and reviewed on familiar
ground. Rust was the unknown. I wanted to see whether AI-assisted, test-driven
development could produce a security-sensitive component in a language I
barely knew.

AI wrote much of the Rust. I set the design, the tests, and the constraints,
and reviewed what went in. [`AGENTS.md`](AGENTS.md) holds the rules the coding
agents worked to.

- **Tests first.** Unit tests and a Docker integration matrix pinned down the
  behaviour, so correctness never depended on my Rust intuition.
- **Guardrails over trust.** `unsafe` is denied outside the FFI boundary, every
  unsafe operation carries a `// SAFETY:` justification, Clippy runs with
  warnings denied, and release builds keep overflow checks on.
- **Code that explains itself.** Comments focus on *why*: ownership,
  concurrency, shutdown ordering, and what crosses the C boundary, so a Go or
  TypeScript developer can follow it.

## Development

```sh
make test                       # unit tests
make audit                      # rustfmt, Clippy, tests, unsafe-code audit
make scenario SCENARIO=plain    # one Docker integration scenario
make scenarios                  # the full integration matrix
make playground                 # broker + Node-RED HTTP backend demo
```

The integration scenarios generate their own test certificates. The playground
is described in [`playground/README.md`](playground/README.md).

## License

[MIT](LICENSE)
