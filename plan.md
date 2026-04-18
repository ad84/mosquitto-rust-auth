# mosquitto-rust-auth Progress Plan

Last updated: 2026-04-18

## Original Plan Status

1. Adapt C shim naming and config: Completed
   - C shim compatibility updates are in place for Mosquitto plugin and broker header naming variants.

2. Scaffold Rust cdylib crate: Completed
   - Rust crate layout, build script, and cdylib output path are established.

3. Implement FFI type layer: Completed
   - Rust/C boundary types and exported bridge entry points are implemented.

4. Implement core lifecycle stub: Completed
   - Core lifecycle functions are wired through the bridge and runnable.

5. Run build validation: Completed
   - Native cargo build and test were run earlier in this phase.
   - Docker image build succeeded.
   - Cross-platform docker buildx build for linux/arm64 succeeded.

## Completed In This Session

1. Removed static x86_64 target pinning from Dockerfile build logic.
2. Added TARGETARCH-driven Rust target selection for amd64 and arm64.
3. Improved incremental Docker caching with cache mounts for apk, cargo registry/git, and target output.
4. Split copy layers for better rebuild performance and fixed cargo fetch pre-copy requirements by copying src/lib.rs before dependency fetch.
5. Verified linux/arm64 image build end-to-end via buildx.

## Next Actions

1. Run broader parity validation scenarios from this folder (files, http, jwt behavior paths).
2. Close remaining parity gap noted in README: cache sweeper thread lifecycle parity.
3. Add reusable buildx cache export/import flags to local and CI build commands for faster cold builds.
4. Stage and commit only intended source changes for the next checkpoint.

## Quick Resume Commands

1. Build default image
   - docker build -t mosquitto-rust-auth:dev .

2. Validate arm64 image path
   - docker buildx build --platform linux/arm64 -t mosquitto-rust-auth:arm64-test --load .