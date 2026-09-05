# Repository Guidelines

## Project Structure & Module Organization

The Rust 2024 crate lives in `src/`. `lib.rs` exposes the C ABI, `core.rs` coordinates lifecycle and caching, `config.rs` parses broker options, and `backend/` contains the files, HTTP, and remote JWT implementations. Keep raw FFI types in `ffi.rs` and the Mosquitto-facing bridge in `c-shim/`. Build support is in `build.rs` and `scripts/`.

Container integration fixtures and scenarios live in `docker-tests/`; JavaScript MQTT checks are in `mqtt-tests/`. Reusable configuration and credential fixtures belong in `test-assets/`. `playground/` is the local Docker Compose demo, while design and migration notes live in `docs/` and the future API contract in `proto/`.

## Build, Test, and Development Commands

- `make build` (or `make`) builds the local Mosquitto plugin `.so`; it requires the Rust toolchain, Zig, and `cargo-zigbuild`.
- `make build-config` prints the resolved architecture, libc target, source, and output paths without compiling.
- `make test` runs the Rust unit-test suite.
- `make audit` runs `cargo fmt --check`, Clippy with warnings denied, unit tests, and the repository's unsafe/code-execution audit.
- `make scenario SCENARIO=plain` runs one Docker integration scenario; `make scenarios` runs the complete matrix.
- `make playground` starts the broker and Node-RED demo with Docker Compose.

## Coding Style & Naming Conventions

Use standard `rustfmt` output (four-space indentation) and keep Clippy warning-free. Follow Rust conventions: `snake_case` functions and modules, `CamelCase` types and traits, and `SCREAMING_SNAKE_CASE` constants. Keep exported ABI functions thin, document every `unsafe` function with a `# Safety` section, and place a `// SAFETY:` justification directly beside each unsafe operation. Production unsafe code is intentionally limited to `src/lib.rs`, `src/config.rs`, and `src/ffi.rs`.

## Testing Guidelines

Place unit tests in a sibling `#[cfg(test)] mod tests` and name them by observable behavior, such as `create_rejects_null_inputs`. Add regression tests for parsing, caching, FFI validation, and backend response handling. For broker-facing behavior, extend `docker-tests/run-scenario.sh`, its Compose services, and `mqtt-tests/mqtt-tests.js`. Run `make audit` before submitting; use `make scenarios` when changing transport, TLS, cache, or backend behavior. No numeric coverage threshold is defined.

## Commit & Pull Request Guidelines

Recent history uses short, imperative summaries (for example, `added comments` and `new cache`), but contributors should make them specific: `fix cache expiry during shutdown`. Keep commits focused. Pull requests should explain the behavior change, security or ABI impact, configuration changes, and tests run. Link relevant issues and include logs or configuration snippets for integration changes; screenshots are only useful for playground UI changes.
