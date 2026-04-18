# gRPC Backend Carry-Forward Notes

This repository does not currently build or ship a gRPC backend path, but these notes preserve the contract and extraction details needed if that backend returns later.

## Assets Already Copied Locally

- `proto/mosquitto/auth/v1/auth_plugin.proto`: public backend-facing contract snapshot.
- `docs/result-model.md`: fail-closed decision semantics.
- `docs/extraction-move-plan.md`: standalone-repo move checklist.

These are the only files that should be required immediately for a future gRPC design pass.

## Contract Invariants To Preserve

- Keep the four-RPC service shape: `Init`, `AuthUser`, `AuthAcl`, `Cleanup`.
- Keep `DecisionResult` as a three-state usable model: `GRANTED`, `REJECTED`, `ERROR`.
- Keep `ERROR` fail-closed. Backend transport failures, timeouts, decode failures, and unexpected statuses must be treated as deny-on-error.
- Keep `AclAccess` numeric values aligned with Mosquitto's values.
- Keep registration flexibility for auth-only, ACL-only, and combined flows if the future backend exposes plugin registration controls.
- Keep plain, TLS, and mTLS transport as expected validation modes if the old gRPC transport class returns.

## Historical gRPC Option Surface

If you revive the old experimental backend shape, these were the gRPC-facing Mosquitto options:

- `auth_opt_not_go_auth_grpc_target`
- `auth_opt_not_go_auth_grpc_timeout_ms`
- `auth_opt_not_go_auth_grpc_insecure`
- `auth_opt_not_go_auth_grpc_server_name`
- `auth_opt_not_go_auth_grpc_ca_file`
- `auth_opt_not_go_auth_grpc_client_cert_file`
- `auth_opt_not_go_auth_grpc_client_key_file`
- `auth_opt_not_go_auth_grpc_fail_on_dial_error`

The old parity note explicitly allowed the gRPC backend option surface to diverge from the native backend surface, so treat these as a starting point rather than a locked compatibility promise.

## Post-Split Proto Task

The copied proto still carries the parent repository's current Go package path. After the new repository location is final, update:

- `option go_package` in `proto/mosquitto/auth/v1/auth_plugin.proto`

Do that once, after the new repository path is known, so generated clients do not churn twice.

## If You Want To Reuse The Old Experimental Bridge

These are the parent-repo sources most likely to matter:

- `c-shim/backend_grpc.cpp`
- `c-shim/core_bridge.cpp`
- `c-shim/core_bridge.h`
- `cpp-core/generated/`
- `backend-go/cmd/`
- `docs/DEVELOPER_GUIDE.md` gRPC toolchain section
- `docs/parity-contract.md`

Those are optional carry-forward sources. They are not required for the current standalone Rust-native backend set.

## Tooling Baseline If gRPC Returns

- `protoc`
- `grpc_cpp_plugin` if a C++ transport layer returns
- pinned Go generators if you regenerate Go fixtures or clients
- protobuf and gRPC C++ development headers if the bridge is rebuilt in C++

None of that tooling is required for the current Rust-native `files`, `http`, or remote `jwt` paths.