# mosquitto-rust-auth Extraction Move Plan

This note is the local checklist for lifting `mosquitto-rust-auth/` out of the parent repository and turning it into its own repository.

## Current Assessment

- The runtime, Dockerfiles, compose harness, test fixtures, Rust sources, and C shim already live inside this subtree.
- The only parent-repo assumption found in the local tree was the README's old root-level audit command. The crate now carries its own local `scripts/audit-rust-auth.sh`.
- `docker-tests/compose.yaml` uses `../test-assets/...` volume mounts, but those paths are internal to this subtree because `docker-tests/` and `test-assets/` are siblings here. They remain valid after the split.
- A future gRPC contract snapshot has been copied into `proto/mosquitto/auth/v1/auth_plugin.proto` so the new repository does not need to reach back into the parent tree for that file.

## Copy Set

Keep these directories and files together when you split the repo:

- `Cargo.toml`, `Cargo.lock`, `build.rs`, `Dockerfile`, `README.md`
- `src/`
- `c-shim/`
- `docker/`
- `docker-tests/`
- `mqtt-tests/`
- `test-assets/`
- `arm64/`
- `scripts/`
- `docs/`
- `proto/`

Do not carry local build output into the new repository baseline:

- `target/`
- `mosquitto-rust-auth-broker-*.tar`

`README.html` is derived documentation. Keep it only if you intentionally want the generated artifact in the new repository.

## Suggested Move Sequence

1. Copy the contents of `mosquitto-rust-auth/` into the new repository root.
2. Remove any copied build artifacts before the first commit.
3. Decide the final repository/module path.
4. Update the copied proto's `option go_package` once that path is known.
5. Run the local validation commands from the new repository root.
6. Commit the raw extraction snapshot before any renames or feature work.

## Day-1 Validation

Run these from the extracted repository root:

```sh
cargo test
bash scripts/audit-rust-auth.sh
docker compose -f docker-tests/compose.yaml config --quiet
bash docker-tests/run-scenario.sh plain
```

`bash docker-tests/run-scenario.sh all` is the fuller local parity pass once the baseline `plain` scenario succeeds.

## Known Follow-Up Decisions

- Decide whether the new repository wants a small local `Makefile` or whether direct `cargo` and `bash` commands are enough.
- Decide whether to keep `README.html` versioned or regenerate it as part of release/documentation publishing.
- Decide the final Go module path only when you know the new repository location. Until then, keep the proto contract content unchanged and treat the `go_package` update as a post-copy rename step.

## Future gRPC Reintroduction

If the standalone repository later re-adds a gRPC backend, start with these local assets first:

- `proto/mosquitto/auth/v1/auth_plugin.proto`
- `docs/result-model.md`
- `docs/grpc-backend-carry-forward.md`

Only reach back to the parent repository if you want to reuse the old experimental bridge implementation or its tester backend.