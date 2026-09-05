#!/bin/sh
set -eu

usage() {
  cat <<'EOF'
usage: build-plugin.sh [--print-config]

Builds the Mosquitto auth plugin shared object for the local host toolchain.
On Alpine hosts the default target libc is musl. On Debian and Ubuntu hosts the
default target libc is gnu. Override with MOSQUITTO_RUST_AUTH_TARGET_LIBC when
you need a different output.

Environment overrides:
  TARGETARCH                            Target architecture: amd64 or arm64.
  MOSQUITTO_RUST_AUTH_TARGET_LIBC      Target libc: gnu or musl.
  MOSQUITTO_VERSION                     Mosquitto source version. Default: 2.1.2.
  MOSQUITTO_RUST_AUTH_OUTPUT            Output .so path.
  MOSQUITTO_RUST_AUTH_DOWNLOAD_ROOT     Directory used to cache Mosquitto source.
  MOSQUITTO_RUST_AUTH_MOSQUITTO_SRC     Existing Mosquitto source tree.
  MOSQUITTO_RUST_AUTH_INCLUDE_DIR       Include directory containing mosquitto_plugin.h.
  MOSQUITTO_RUST_AUTH_SYSTEM_INCLUDE_DIR System include directory. Default: /usr/include.
  MOSQUITTO_RUST_AUTH_CJSON_INCLUDE_DIR cJSON include directory. Default: /usr/include/cjson.
  CARGO                                 Cargo executable. Default: cargo.
  ZIG                                   Zig executable. Default: zig.
EOF
}

ensure_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "missing required command: $1" >&2
    exit 1
  fi
}

ensure_cargo_zigbuild() {
  if ! "$cargo_cmd" zigbuild --help >/dev/null 2>&1; then
    cat >&2 <<'EOF'
missing cargo-zigbuild.
install it with:
  cargo install --locked cargo-zigbuild
EOF
    exit 1
  fi
}

resolve_target_arch() {
  if [ -n "$target_arch" ]; then
    return
  fi

  case "$(uname -m)" in
    x86_64|amd64)
      target_arch="amd64"
      ;;
    aarch64|arm64)
      target_arch="arm64"
      ;;
    *)
      echo "unsupported host architecture: $(uname -m); set TARGETARCH=amd64 or TARGETARCH=arm64" >&2
      exit 1
      ;;
  esac
}

resolve_target_libc() {
  if [ -n "$target_libc" ]; then
    return
  fi

  if [ -f /etc/alpine-release ]; then
    target_libc="musl"
    return
  fi

  target_libc="gnu"
}

resolve_targets() {
  case "$target_arch:$target_libc" in
    amd64:gnu)
      rust_target="x86_64-unknown-linux-gnu"
      zig_target="x86_64-linux-gnu"
      ;;
    amd64:musl)
      rust_target="x86_64-unknown-linux-musl"
      zig_target="x86_64-linux-musl"
      ;;
    arm64:gnu)
      rust_target="aarch64-unknown-linux-gnu"
      zig_target="aarch64-linux-gnu"
      ;;
    arm64:musl)
      rust_target="aarch64-unknown-linux-musl"
      zig_target="aarch64-linux-musl"
      ;;
    *)
      echo "unsupported build target: TARGETARCH=$target_arch libc=$target_libc" >&2
      exit 1
      ;;
  esac
}

download_mosquitto_source() {
  if [ -d "$include_dir" ] && [ -f "$include_dir/mosquitto_plugin.h" ]; then
    return
  fi

  mkdir -p "$download_root"
  archive_path="$download_root/mosquitto-v$mosquitto_version.tar.gz"
  source_url="https://github.com/eclipse-mosquitto/mosquitto/archive/refs/tags/v${mosquitto_version}.tar.gz"

  if [ ! -f "$archive_path" ]; then
    if command -v wget >/dev/null 2>&1; then
      wget -O "$archive_path" "$source_url"
    elif command -v curl >/dev/null 2>&1; then
      curl -fsSL -o "$archive_path" "$source_url"
    else
      echo "missing downloader: install wget or curl, or set MOSQUITTO_RUST_AUTH_MOSQUITTO_SRC" >&2
      exit 1
    fi
  fi

  rm -rf "$mosquitto_src_dir"
  mkdir -p "$mosquitto_src_dir"
  tar -xzf "$archive_path" -C "$mosquitto_src_dir" --strip-components=1

  if [ ! -f "$include_dir/mosquitto_plugin.h" ]; then
    echo "failed to prepare Mosquitto headers under $include_dir" >&2
    exit 1
  fi
}

print_config() {
  cat <<EOF
TARGETARCH=$target_arch
TARGET_LIBC=$target_libc
RUST_TARGET=$rust_target
ZIG_TARGET=$zig_target
MOSQUITTO_VERSION=$mosquitto_version
MOSQUITTO_SOURCE_DIR=$mosquitto_src_dir
INCLUDE_DIR=$include_dir
OUTPUT_PATH=$output_path
EOF
}

print_only=false

if [ "$#" -gt 1 ]; then
  usage >&2
  exit 1
fi

if [ "$#" -eq 1 ]; then
  case "$1" in
    --print-config)
      print_only=true
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 1
      ;;
  esac
fi

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
project_dir="$(CDPATH= cd -- "$script_dir/.." && pwd)"

target_arch="${TARGETARCH:-}"
target_libc="${MOSQUITTO_RUST_AUTH_TARGET_LIBC:-}"
mosquitto_version="${MOSQUITTO_VERSION:-2.1.2}"
download_root="${MOSQUITTO_RUST_AUTH_DOWNLOAD_ROOT:-$project_dir/target/mosquitto-src}"
mosquitto_src_dir="${MOSQUITTO_RUST_AUTH_MOSQUITTO_SRC:-$download_root/v$mosquitto_version}"
include_dir="${MOSQUITTO_RUST_AUTH_INCLUDE_DIR:-$mosquitto_src_dir/include}"
cargo_cmd="${CARGO:-cargo}"
zig_cmd="${ZIG:-zig}"
system_include_dir="${MOSQUITTO_RUST_AUTH_SYSTEM_INCLUDE_DIR:-/usr/include}"
cjson_include_dir="${MOSQUITTO_RUST_AUTH_CJSON_INCLUDE_DIR:-/usr/include/cjson}"

resolve_target_arch
resolve_target_libc
resolve_targets

output_path="${MOSQUITTO_RUST_AUTH_OUTPUT:-$project_dir/target/$rust_target/release/mosquitto-rust-auth.so}"
rust_staticlib="$project_dir/target/$rust_target/release/libmosquitto_rust_auth.a"

print_config

if [ "$print_only" = true ]; then
  exit 0
fi

ensure_command "$cargo_cmd"
ensure_command rustup
ensure_command "$zig_cmd"
ensure_command tar
ensure_cargo_zigbuild

download_mosquitto_source

if ! rustup target list --installed | grep -qx "$rust_target"; then
  rustup target add "$rust_target"
fi

cd "$project_dir"
"$cargo_cmd" zigbuild --release --target "$rust_target"

mkdir -p "$(dirname -- "$output_path")"

# Optimize the C shim while retaining undefined-behavior and stack checks.
"$zig_cmd" cc \
  -target "$zig_target" \
  -O2 -fsanitize=undefined -fstack-protector-strong \
  -shared \
  -fPIC \
  -I "$include_dir" \
  -I "$system_include_dir" \
  -I "$cjson_include_dir" \
  c-shim/plugin.c \
  "$rust_staticlib" \
  -Wl,--no-as-needed \
  -lgcc_s \
  -Wl,--as-needed \
  -lc \
  -lm \
  -lpthread \
  -o "$output_path"

echo "built $output_path"
