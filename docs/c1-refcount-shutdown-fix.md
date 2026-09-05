# C-1 Assessment: Shutdown UAF race on `state->core`

Last updated: 2026-07-11

## Status: Not exploitable in Mosquitto 2.1.x

The original review (C-1) flagged a use-after-free race on `rust_auth_state`
and `state->core` during `mosquitto_plugin_cleanup`, attributing it to
concurrent callback dispatch from the HTTP API's libmicrohttpd worker threads.

After deeper investigation of the Mosquitto 2.1.2 broker source (vendored at
`target/mosquitto-src/v2.1.2/`) and libmicrohttpd 1.0.0, **this race does not
exist during normal broker shutdown or reload.** The broker's shutdown
ordering provides a happens-before guarantee that eliminates the UAF window.

## Broker shutdown ordering (the lifetime guarantee)

The Mosquitto broker shutdown sequence in `mosquitto.c` is:

```
line 359:  listeners__stop();          // stops all listeners, joins threads
  ...       context cleanup, db close ...
line 385:  plugin__unload_all();        // calls mosquitto_plugin_cleanup
```

`listeners__stop()` (`listeners.c:313`) iterates all listeners and for each
HTTP API listener calls `http_api__stop()` (`http_api.c:559`), which calls
`MHD_stop_daemon(listener->mhd)`.

### MHD_stop_daemon is a blocking join

Mosquitto starts the HTTP API daemon with `MHD_USE_AUTO_INTERNAL_THREAD` and
no `MHD_OPTION_THREAD_POOL_SIZE` (`http_api.c:454,521-541`). This creates a
single internal polling thread (`daemon.c:8744-8748`).

`MHD_stop_daemon` (`daemon.c:9255`) for this configuration:

1. Sets `daemon->shutdown = true` (line 9277)
2. Signals the ITC to wake the polling thread (line 9333)
3. **Joins the polling thread** via `MHD_thread_handle_ID_join_thread_` (line 9352)

The polling thread (`MHD_polling_thread`, `daemon.c:5990`) exits its loop when
`daemon->shutdown` is true, then calls `close_all_connections(daemon)` (line
6037) — which shuts down all connection sockets and joins any per-connection
threads (lines 9196-9217) — before returning. The join at line 9352 blocks
until the polling thread has fully completed.

**Result:** `MHD_stop_daemon` does not return until all MHD worker threads
have exited. No MHD thread can be executing our callback after
`listeners__stop()` returns.

### Plugin unload happens after listeners are stopped

Since `plugin__unload_all()` (line 385) runs after `listeners__stop()` (line
359), all MHD worker threads have already been joined by the time
`mosquitto_plugin_cleanup` is called. No concurrent callback dispatch is
possible.

### Reload path is also safe

The broker reload path (`plugin_reload.c:50` → `plugin__handle_reload_single`)
only fires `MOSQ_EVT_RELOAD` callbacks. It never calls `plugin_cleanup_v5`.
Plugin cleanup only runs during full broker shutdown via `plugin__unload_all`.

## Why the refcount plan was rejected

A proposed refcount-based fix (documented in the superseded draft of this
assessment) was rejected for three reasons:

1. **The refcount itself accesses freed memory.** The broker's
   `DL_FOREACH_SAFE` fetches `cb_base->userdata` (our `state` pointer) and
   then calls our callback with it. If the MHD thread is preempted between
   fetching `cb_base` and entering our callback, cleanup could free `state`,
   and the callback would execute `atomic_fetch_add(&state->refcount, ...)`
   on freed memory. A refcount embedded in the object whose lifetime is
   uncertain is fundamentally unsound for this purpose.

2. **The race it was fixing doesn't exist.** The broker joins all MHD threads
   before calling plugin cleanup, so the concurrent dispatch window is
   already closed by the broker's shutdown ordering.

3. **The plan broke the configured shutdown timeout.** The unbounded
   `while (remaining > 0) { pthread_cond_wait(...); }` would block shutdown
   indefinitely if a callback were stuck, contradicting
   `rust_auth_shutdown_timeout_ms` and the bounded `destroy_wait` in
   `core.rs:371`.

## What was done instead

A comment was added to `mosquitto_plugin_cleanup` in `c-shim/plugin.c`
documenting the broker shutdown ordering as the lifetime guarantee that makes
reading `state->core` and freeing `state` safe without additional
synchronization. The existing `begin_shutdown` / `destroy_wait` drain
mechanism in the Rust core is retained as defensive coverage; under normal
shutdown, `active_callbacks` is already zero by the time `destroy_wait` runs.

## Watch item for future Mosquitto versions

This safety guarantee depends on the broker's shutdown ordering:
`listeners__stop()` before `plugin__unload_all()`. If a future Mosquitto
version reorders shutdown (stopping plugins before listeners), or introduces
another concurrent callback dispatch path that is not joined before plugin
cleanup, this assumption would need to be revisited. The comment in
`mosquitto_plugin_cleanup` flags this dependency.