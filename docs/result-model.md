# Result Model

The future gRPC contract should keep auth decisions distinct from transport status.

## Decision Results

`DecisionResponse.result` uses a four-value enum:

- `DECISION_RESULT_UNSPECIFIED = 0`
- `DECISION_RESULT_REJECTED = 1`
- `DECISION_RESULT_GRANTED = 2`
- `DECISION_RESULT_ERROR = 3`

`UNSPECIFIED` is invalid for normal responses and should be treated by the plugin as an internal error.

`GRANTED` means the backend produced a positive decision.

`REJECTED` means the backend produced a negative but expected policy decision.

`ERROR` means the backend handled the RPC but could not return a trustworthy decision. The plugin must fail closed.

## Mapping To Mosquitto

For username/password checks:

- `GRANTED` maps to `MOSQ_ERR_SUCCESS`
- `REJECTED` maps to `MOSQ_ERR_AUTH`
- `ERROR` maps to `MOSQ_ERR_AUTH`

For ACL checks:

- `GRANTED` maps to `MOSQ_ERR_SUCCESS`
- `REJECTED` maps to `MOSQ_ERR_ACL_DENIED`
- `ERROR` maps to `MOSQ_ERR_ACL_DENIED`

Transport failures, timeouts, protobuf decoding failures, and unexpected gRPC statuses should also be treated as fail-closed plugin errors and mapped the same way as `ERROR`.

## Why Not Bool

A boolean `ok` response is too weak for a broker plugin contract because it collapses normal denial and backend failure into the same application signal.

The contract should preserve the distinction between:

- auth rejected
- auth granted
- internal error

The public gRPC contract should keep that distinction even if the broker ultimately denies in both rejected and error cases.

## ACL Access Values

The public `AclAccess` enum should keep the Mosquitto numeric values instead of inventing a new numbering scheme:

- `ACL_ACCESS_NONE = 0`
- `ACL_ACCESS_READ = 1`
- `ACL_ACCESS_WRITE = 2`
- `ACL_ACCESS_READWRITE = 3`
- `ACL_ACCESS_SUBSCRIBE = 4`

This avoids avoidable translation bugs for backend authors who already know Mosquitto semantics.