fn main() {
    println!("cargo:rerun-if-changed=c-shim/plugin.c");
    println!("cargo:rerun-if-changed=c-shim/core_bridge.h");
    println!("cargo:rerun-if-changed=c-shim/plugin_state.h");
}
