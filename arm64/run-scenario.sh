#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <plain|files-cache|broker-mqtt-tls|broker-mtls-acl|broker-wss|http-plain|http-cache|http-tls|http-cache-tls|http-wss|http-cache-wss|jwt-plain|jwt-cache|jwt-tls|jwt-cache-tls|jwt-wss|jwt-cache-wss|http-backend-tls|jwt-backend-tls|backend-fault-acl-500|backend-fault-auth-500|backend-fault-malformed>" >&2
  exit 1
fi

scenario="$1"
script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
project_dir="$(CDPATH= cd -- "$script_dir/.." && pwd)"

: "${MOSQUITTO_RUST_AUTH_BROKER_IMAGE:=mosquitto-rust-auth-broker-arm64:latest}"
: "${MOSQUITTO_RUST_AUTH_MQTT_TESTS_IMAGE:=mosquitto-rust-auth-mqtt-tests-arm64:latest}"
: "${MOSQUITTO_RUST_AUTH_BACKEND_FIXTURE_IMAGE:=mosquitto-rust-auth-backend-fixture-arm64:latest}"
: "${MOSQUITTO_RUST_AUTH_COMPOSE_PROJECT_NAME:=mosquitto-rust-auth-arm64}"

for image in "$MOSQUITTO_RUST_AUTH_BROKER_IMAGE" "$MOSQUITTO_RUST_AUTH_MQTT_TESTS_IMAGE" "$MOSQUITTO_RUST_AUTH_BACKEND_FIXTURE_IMAGE"; do
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    echo "required image not found: $image" >&2
    echo "load image tar files first with ./docker-load-images.sh" >&2
    exit 1
  fi
done

export MOSQUITTO_RUST_AUTH_COMPOSE_BUILD=false
export MOSQUITTO_RUST_AUTH_BROKER_IMAGE
export MOSQUITTO_RUST_AUTH_MQTT_TESTS_IMAGE
export MOSQUITTO_RUST_AUTH_BACKEND_FIXTURE_IMAGE
export MOSQUITTO_RUST_AUTH_COMPOSE_PROJECT_NAME

exec bash "$project_dir/docker-tests/run-scenario.sh" "$scenario"