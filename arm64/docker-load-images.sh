#!/bin/sh
set -eu

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
artifact_dir="${ARTIFACT_DIR:-$script_dir/artifacts}"
container_cli="${CONTAINER_CLI:-}"

: "${MOSQUITTO_RUST_AUTH_BROKER_IMAGE:=mosquitto-rust-auth-broker-arm64:latest}"
: "${MOSQUITTO_RUST_AUTH_MQTT_TESTS_IMAGE:=mosquitto-rust-auth-mqtt-tests-arm64:latest}"

required_tars="
mosquitto-rust-auth-broker-arm64.tar
mosquitto-rust-auth-mqtt-tests-arm64.tar
mosquitto-rust-auth-backend-fixture-arm64.tar
"

if [ -z "$container_cli" ]; then
  if command -v podman >/dev/null 2>&1; then
    container_cli=podman
  elif command -v docker >/dev/null 2>&1; then
    container_cli=docker
  else
    echo "podman or docker command not found" >&2
    exit 1
  fi
fi

missing=0
for tar_name in $required_tars; do
  if [ ! -f "$artifact_dir/$tar_name" ]; then
    echo "[arm64-load] missing required artifact: $artifact_dir/$tar_name" >&2
    missing=1
  fi
done

if [ "$missing" -ne 0 ]; then
  echo "[arm64-load] build/sync artifacts first:" >&2
  echo "[arm64-load]   ./build-images.sh" >&2
  echo "[arm64-load]   ./rsync-to-host.sh" >&2
  exit 1
fi

for tar_file in "$artifact_dir"/*.tar; do
  echo "[arm64-load] $container_cli load -i $tar_file"
  "$container_cli" load -i "$tar_file"
done

for image in "$MOSQUITTO_RUST_AUTH_BROKER_IMAGE" "$MOSQUITTO_RUST_AUTH_MQTT_TESTS_IMAGE"; do
  if ! "$container_cli" image inspect "$image" >/dev/null 2>&1; then
    echo "[arm64-load] expected image is missing after load: $image" >&2
    exit 1
  fi
done

echo "[arm64-load] loaded images with $container_cli"