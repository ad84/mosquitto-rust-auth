#!/usr/bin/env bash

set -euo pipefail

if [ "$#" -gt 1 ]; then
  echo "usage: $0 [all|plain|broker-mqtt-tls|broker-mtls-acl|broker-wss|http-plain|jwt-plain]" >&2
  exit 1
fi

scenario_arg="${1:-all}"
script_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
compose_file="$script_dir/compose.yaml"
compose_project_name="${MOSQUITTO_RUST_AUTH_COMPOSE_PROJECT_NAME:-mosquitto-rust-auth}"
compose_build="${MOSQUITTO_RUST_AUTH_COMPOSE_BUILD:-true}"
cert_dir="$(mktemp -d)"
validation_started_at="$(date +%s)"

ca_cert="$cert_dir/ca.pem"
ca_key="$cert_dir/ca-key.pem"
ca_serial="$cert_dir/ca.srl"
broker_cert="$cert_dir/broker.pem"
broker_key="$cert_dir/broker-key.pem"
broker_csr="$cert_dir/broker.csr"
broker_ext="$cert_dir/broker.ext"
mqtt_client_cert="$cert_dir/mqtt-client.pem"
mqtt_client_key="$cert_dir/mqtt-client-key.pem"
mqtt_client_csr="$cert_dir/mqtt-client.csr"
mqtt_client_ext="$cert_dir/mqtt-client.ext"

log_step() {
  printf '==> %s\n' "$*"
}

log_section() {
  printf '\n%s\n' '============================================================'
  printf '%s\n' "$*"
  printf '%s\n' '============================================================'
}

compose() {
  docker compose -p "$compose_project_name" -f "$compose_file" "$@"
}

cleanup() {
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$cert_dir"
}

service_requested() {
  local wanted="$1"
  shift

  local service
  for service in "$@"; do
    if [ "$service" = "$wanted" ]; then
      return 0
    fi
  done

  return 1
}

run_mqtt_test() {
  local broker_url="$1"
  shift

  compose run --rm \
    -e MOSQUITTO_RUST_AUTH_MQTT_URL="$broker_url" \
    "$@" \
    mqtt-tests
}

generate_cert_bundle() {
  log_step "Generating temporary broker TLS materials in $cert_dir"

  openssl req -x509 -newkey rsa:2048 -sha256 -nodes \
    -keyout "$ca_key" \
    -out "$ca_cert" \
    -days 1 \
    -subj "/CN=mosquitto-rust-auth compose root" >/dev/null 2>&1

  cat >"$broker_ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:broker,DNS:localhost,IP:127.0.0.1
EOF

  openssl req -newkey rsa:2048 -nodes \
    -keyout "$broker_key" \
    -out "$broker_csr" \
    -subj "/CN=broker" >/dev/null 2>&1

  openssl x509 -req \
    -in "$broker_csr" \
    -CA "$ca_cert" \
    -CAkey "$ca_key" \
    -CAcreateserial \
    -CAserial "$ca_serial" \
    -out "$broker_cert" \
    -days 1 \
    -sha256 \
    -extfile "$broker_ext" >/dev/null 2>&1

  cat >"$mqtt_client_ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
EOF

  openssl req -newkey rsa:2048 -nodes \
    -keyout "$mqtt_client_key" \
    -out "$mqtt_client_csr" \
    -subj "/CN=test_user" >/dev/null 2>&1

  openssl x509 -req \
    -in "$mqtt_client_csr" \
    -CA "$ca_cert" \
    -CAkey "$ca_key" \
    -CAserial "$ca_serial" \
    -out "$mqtt_client_cert" \
    -days 1 \
    -sha256 \
    -extfile "$mqtt_client_ext" >/dev/null 2>&1

  chmod 755 "$cert_dir"
  chmod 644 "$cert_dir"/*
}

show_startup_logs() {
  if service_requested backend "$@"; then
    log_step "Recent backend startup log lines"
    compose logs --no-color --tail=8 backend || true
  fi

  log_step "Recent broker startup log lines"
  compose logs --no-color --tail=10 broker || true
}

compose_up() {
  local services=("$@")
  local build_services=("$@" mqtt-tests)

  if [ "$compose_build" = "true" ]; then
    log_step "Building local compose images"
    compose build "${build_services[@]}"
  fi

  log_step "Starting services: ${services[*]}"
  compose up -d "${services[@]}"
  show_startup_logs "${services[@]}"
}

wait_for_broker() {
  local broker_url="$1"
  local attempts=15

  shift

  while [ "$attempts" -gt 0 ]; do
    if run_mqtt_test "$broker_url" \
      -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-allow \
      -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=wait-for-broker \
      -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic \
      -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=ready \
      "$@" >/dev/null 2>&1; then
      return 0
    fi

    attempts="$((attempts - 1))"
    sleep 1
  done

  log_step "Broker did not become ready"
  compose logs --no-color broker >&2 || true
  return 1
}

validate_plain_mqtt() {
  local broker_url="$1"

  shift

  log_step "Checking MQTT publish succeeds via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-allow \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic \
    -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=allowed \
    "$@"

  log_step "Checking invalid password is rejected via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=connect-failure \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=wrong \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    "$@"

  log_step "Checking publish deny on denied/topic via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-deny \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=denied/topic \
    -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=denied \
    "$@"

  log_step "Checking subscribe allow on test/topic via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=subscribe-allow \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic \
    "$@"

  log_step "Checking subscribe deny on denied/topic via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=subscribe-deny \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=denied/topic \
    "$@"
}

validate_secure_mqtt() {
  local broker_url="$1"

  validate_plain_mqtt "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem
}

validate_mtls_acl_mqtt() {
  local broker_url="$1"

  log_step "Checking broker mTLS publish succeeds with a valid client certificate"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-allow \
    -e MOSQUITTO_RUST_AUTH_MQTT_USE_CREDENTIALS=false \
    -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_CERT_FILE=/certs/mqtt-client.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_KEY_FILE=/certs/mqtt-client-key.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic \
    -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=allowed

  log_step "Checking broker mTLS rejects clients without a certificate"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=connect-failure \
    -e MOSQUITTO_RUST_AUTH_MQTT_USE_CREDENTIALS=false \
    -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client

  log_step "Checking broker mTLS publish deny path"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-deny \
    -e MOSQUITTO_RUST_AUTH_ALLOW_PUBLISH_FAILURE_TIMEOUT=true \
    -e MOSQUITTO_RUST_AUTH_MQTT_USE_CREDENTIALS=false \
    -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_CERT_FILE=/certs/mqtt-client.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_KEY_FILE=/certs/mqtt-client-key.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=denied/topic \
    -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=denied

  log_step "Checking broker mTLS subscribe allow path"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=subscribe-allow \
    -e MOSQUITTO_RUST_AUTH_MQTT_USE_CREDENTIALS=false \
    -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_CERT_FILE=/certs/mqtt-client.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_KEY_FILE=/certs/mqtt-client-key.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic

  log_step "Checking broker mTLS subscribe deny path"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=subscribe-deny \
    -e MOSQUITTO_RUST_AUTH_MQTT_USE_CREDENTIALS=false \
    -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_CERT_FILE=/certs/mqtt-client.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_KEY_FILE=/certs/mqtt-client-key.pem \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=denied/topic
}

validate_jwt_mqtt() {
  local broker_url="$1"

  log_step "Checking JWT-backed MQTT publish succeeds via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-allow \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic \
    -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=allowed

  log_step "Checking invalid JWT token is rejected via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=connect-failure \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=wrong-token \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client

  log_step "Checking JWT-backed publish deny on denied/topic via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-deny \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=denied/topic \
    -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=denied

  log_step "Checking JWT-backed subscribe allow on test/topic via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=subscribe-allow \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic

  log_step "Checking JWT-backed subscribe deny on denied/topic via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=subscribe-deny \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=denied/topic
}

run_scenario() {
  local name="$1"
  local auth_config="$2"
  local listener_config="$3"
  local broker_url="$4"
  local scenario_started_at elapsed
  local services=(broker)

  scenario_started_at="$(date +%s)"

  log_section "Scenario: $name"
  compose down -v --remove-orphans >/dev/null 2>&1 || true

  export MOSQUITTO_RUST_AUTH_CERT_DIR="$cert_dir"
  export MOSQUITTO_RUST_AUTH_BROKER_TARGET=broker
  export MOSQUITTO_RUST_AUTH_AUTH_CONFIG="$script_dir/conf.d/$auth_config"
  export MOSQUITTO_RUST_AUTH_LISTENER_CONFIG="$script_dir/listeners/$listener_config"

  if [ "$name" = "http-plain" ] || [ "$name" = "jwt-plain" ]; then
    services=(backend broker)
  fi

  compose_up "${services[@]}"

  case "$name" in
    plain)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password
      validate_plain_mqtt mqtt://broker:1883
      ;;
    broker-mqtt-tls)
      wait_for_broker mqtts://broker:8883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password
      validate_secure_mqtt "$broker_url"
      ;;
    broker-mtls-acl)
      wait_for_broker mqtts://broker:8883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USE_CREDENTIALS=false \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_CERT_FILE=/certs/mqtt-client.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_KEY_FILE=/certs/mqtt-client-key.pem
      validate_mtls_acl_mqtt "$broker_url"
      ;;
    broker-wss)
      wait_for_broker wss://broker:8884 \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password
      validate_secure_mqtt "$broker_url"
      ;;
    http-plain)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_plain_mqtt "$broker_url"
      ;;
    jwt-plain)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_jwt_mqtt "$broker_url"
      ;;
    *)
      echo "unknown scenario: $name" >&2
      exit 1
      ;;
  esac

  elapsed="$(( $(date +%s) - scenario_started_at ))"
  log_step "Scenario passed: $name (${elapsed}s)"
}

trap cleanup EXIT

generate_cert_bundle

case "$scenario_arg" in
  all)
    run_scenario plain files.conf plain.conf mqtt://broker:1883
    run_scenario broker-mqtt-tls files.conf tls.conf mqtts://broker:8883
    run_scenario broker-mtls-acl files-acl-only.conf mtls-acl.conf mqtts://broker:8883
    run_scenario broker-wss files.conf wss.conf wss://broker:8884
    run_scenario http-plain http.conf plain.conf mqtt://broker:1883
    run_scenario jwt-plain jwt.conf plain.conf mqtt://broker:1883
    ;;
  plain)
    run_scenario plain files.conf plain.conf mqtt://broker:1883
    ;;
  broker-mqtt-tls)
    run_scenario broker-mqtt-tls files.conf tls.conf mqtts://broker:8883
    ;;
  broker-mtls-acl)
    run_scenario broker-mtls-acl files-acl-only.conf mtls-acl.conf mqtts://broker:8883
    ;;
  broker-wss)
    run_scenario broker-wss files.conf wss.conf wss://broker:8884
    ;;
  http-plain)
    run_scenario http-plain http.conf plain.conf mqtt://broker:1883
    ;;
  jwt-plain)
    run_scenario jwt-plain jwt.conf plain.conf mqtt://broker:1883
    ;;
  *)
    echo "unknown scenario: $scenario_arg" >&2
    exit 1
    ;;
esac

log_step "Compose validation passed after $(( $(date +%s) - validation_started_at ))s"