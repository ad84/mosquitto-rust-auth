#!/bin/sh
set -eu

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
project_dir="$(CDPATH= cd -- "$script_dir/.." && pwd)"
artifact_dir="${ARTIFACT_DIR:-$script_dir/artifacts}"
container_cli="${CONTAINER_CLI:-}"

broker_image="${MOSQUITTO_RUST_AUTH_BROKER_IMAGE:-mosquitto-rust-auth-broker-arm64:latest}"
mqtt_tests_image="${MOSQUITTO_RUST_AUTH_MQTT_TESTS_IMAGE:-mosquitto-rust-auth-mqtt-tests-arm64:latest}"
backend_fixture_image="${MOSQUITTO_RUST_AUTH_BACKEND_FIXTURE_IMAGE:-mosquitto-rust-auth-backend-fixture-arm64:latest}"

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

mkdir -p "$artifact_dir"

echo "[arm64-build] building broker image with $container_cli: $broker_image"
if [ "$container_cli" = "podman" ]; then
  podman build \
    --format oci \
    --platform linux/arm64 \
    --target broker \
    -t "$broker_image" \
    -f "$project_dir/Dockerfile" \
    "$project_dir"
  podman save --format oci-archive -o "$artifact_dir/mosquitto-rust-auth-broker-arm64.tar" "$broker_image"
else
  docker buildx build \
    -f "$project_dir/Dockerfile" \
    --platform linux/arm64 \
    --target broker \
    -t "$broker_image" \
    --output "type=oci,dest=$artifact_dir/mosquitto-rust-auth-broker-arm64.tar" \
    "$project_dir"
fi

echo "[arm64-build] building mqtt-tests image with $container_cli: $mqtt_tests_image"
if [ "$container_cli" = "podman" ]; then
  podman build \
    --format oci \
    --platform linux/arm64 \
    -t "$mqtt_tests_image" \
    -f "$project_dir/docker-tests/Dockerfile.mqtt-tests" \
    "$project_dir"
  podman save --format oci-archive -o "$artifact_dir/mosquitto-rust-auth-mqtt-tests-arm64.tar" "$mqtt_tests_image"
else
  docker buildx build \
    -f "$project_dir/docker-tests/Dockerfile.mqtt-tests" \
    --platform linux/arm64 \
    -t "$mqtt_tests_image" \
    --output "type=oci,dest=$artifact_dir/mosquitto-rust-auth-mqtt-tests-arm64.tar" \
    "$project_dir"
fi

echo "[arm64-build] building backend-fixture image with $container_cli: $backend_fixture_image"
if [ "$container_cli" = "podman" ]; then
  podman build \
    --format oci \
    --platform linux/arm64 \
    -t "$backend_fixture_image" \
    -f "$project_dir/docker-tests/Dockerfile.backend-fixture" \
    "$project_dir"
  podman save --format oci-archive -o "$artifact_dir/mosquitto-rust-auth-backend-fixture-arm64.tar" "$backend_fixture_image"
else
  docker buildx build \
    -f "$project_dir/docker-tests/Dockerfile.backend-fixture" \
    --platform linux/arm64 \
    -t "$backend_fixture_image" \
    --output "type=oci,dest=$artifact_dir/mosquitto-rust-auth-backend-fixture-arm64.tar" \
    "$project_dir"
fi

echo "[arm64-build] artifacts written to $artifact_dir"
ls -lh "$artifact_dir"/*.tar