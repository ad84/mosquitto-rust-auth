#!/bin/sh
set -eu

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
project_dir="$(CDPATH= cd -- "$script_dir/.." && pwd)"
artifact_dir="${ARTIFACT_DIR:-$script_dir/artifacts}"

broker_image="${MOSQUITTO_RUST_AUTH_BROKER_IMAGE:-mosquitto-rust-auth-broker-arm64:latest}"
mqtt_tests_image="${MOSQUITTO_RUST_AUTH_MQTT_TESTS_IMAGE:-mosquitto-rust-auth-mqtt-tests-arm64:latest}"

mkdir -p "$artifact_dir"

echo "[arm64-build] building broker image: $broker_image"
docker buildx build \
  -f "$project_dir/Dockerfile" \
  --platform linux/arm64 \
  --target broker \
  -t "$broker_image" \
  --output "type=docker,dest=$artifact_dir/mosquitto-rust-auth-broker-arm64.tar" \
  "$project_dir"

echo "[arm64-build] building mqtt-tests image: $mqtt_tests_image"
docker buildx build \
  -f "$project_dir/docker-tests/Dockerfile.mqtt-tests" \
  --platform linux/arm64 \
  -t "$mqtt_tests_image" \
  --output "type=docker,dest=$artifact_dir/mosquitto-rust-auth-mqtt-tests-arm64.tar" \
  "$project_dir"

echo "[arm64-build] artifacts written to $artifact_dir"
ls -lh "$artifact_dir"/*.tar