#ifndef RUST_AUTH_C_SHIM_PLUGIN_STATE_H
#define RUST_AUTH_C_SHIM_PLUGIN_STATE_H

/* Minimal C-owned plugin state stored as Mosquitto `user_data`. It is allocated
 * during plugin init, freed during cleanup, and kept private to the shim.
 */

#include <stdbool.h>

#include "core_bridge.h"

typedef struct rust_auth_state {
  bool initialized;
  bool basic_auth_registered;
  bool acl_registered;
  mosquitto_plugin_id_t *identifier;
  /* Owned by the plugin state for the lifetime of the loaded plugin. */
  rust_auth_core_handle *core;
} rust_auth_state;

#endif
