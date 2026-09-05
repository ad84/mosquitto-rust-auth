#!/usr/bin/env bash

set -euo pipefail

if [ "$#" -gt 1 ]; then
  echo "usage: $0 [all|plain|files-cache|files-cache-sweep|bad-bool|overflow-cache-int|overflow-timeout|broker-mqtt-tls|broker-mtls-acl|broker-wss|http-plain|http-cache|http-tls|http-cache-tls|http-wss|http-cache-wss|jwt-plain|jwt-cache|jwt-tls|jwt-cache-tls|jwt-wss|jwt-cache-wss|http-backend-tls|jwt-backend-tls|backend-fault-acl-500|backend-fault-auth-500|backend-fault-malformed]" >&2
  exit 1
fi

scenario_arg="${1:-all}"
script_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
compose_file="$script_dir/compose.yaml"
compose_project_name="${MOSQUITTO_RUST_AUTH_COMPOSE_PROJECT_NAME:-mosquitto-rust-auth}"
compose_build="${MOSQUITTO_RUST_AUTH_COMPOSE_BUILD:-true}"
pooling_client_count="${MOSQUITTO_RUST_AUTH_POOLING_CLIENT_COUNT:-12}"
pooling_min_requests="${MOSQUITTO_RUST_AUTH_POOLING_MIN_REQUESTS:-10}"
pooling_min_reuse_ratio="${MOSQUITTO_RUST_AUTH_POOLING_MIN_REUSE_RATIO:-1.5}"
cache_replay_count="${MOSQUITTO_RUST_AUTH_CACHE_REPLAY_COUNT:-3}"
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
backend_cert="$cert_dir/backend.pem"
backend_key="$cert_dir/backend-key.pem"
backend_csr="$cert_dir/backend.csr"
backend_ext="$cert_dir/backend.ext"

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

fixture_request() {
  local method="$1"
  local path="$2"

  compose exec -T backend node - "$method" "$path" <<'EOF'
const [method, path] = process.argv.slice(2);

(async () => {
  const response = await fetch(`http://127.0.0.1:5081${path}`, { method });
  const body = await response.text();

  if (!response.ok) {
    console.error(body || `fixture request failed: ${response.status}`);
    process.exit(1);
  }

  process.stdout.write(body);
})().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
EOF
}

fixture_request_expect_status() {
  local method="$1"
  local path="$2"
  local expected_status="$3"

  compose exec -T backend node - "$method" "$path" "$expected_status" <<'EOF'
const [method, path, expectedStatusRaw] = process.argv.slice(2);
const expectedStatus = Number(expectedStatusRaw);

(async () => {
  const response = await fetch(`http://127.0.0.1:5081${path}`, { method });
  const body = await response.text();

  if (response.status !== expectedStatus) {
    console.error(body || `fixture request status ${response.status} did not match expected ${expectedStatus}`);
    process.exit(1);
  }

  process.stdout.write(body);
})().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
EOF
}

reset_fixture_stats() {
  log_step "Resetting backend fixture stats"
  fixture_request POST /test/reset >/dev/null
}

fetch_fixture_stats() {
  fixture_request GET /test/stats
}

assert_fixture_stats_cleared() {
  local stats_json

  stats_json="$(fetch_fixture_stats)"
  printf '%s' "$stats_json" | node - <<'EOF'
let input = "";

process.stdin.on("data", (chunk) => {
  input += chunk;
});

process.stdin.on("end", () => {
  const stats = JSON.parse(input);
  const routeCounts = Object.values(stats.routes ?? {});
  const allRoutesZero = routeCounts.every((count) => count === 0);

  if (
    stats.total_requests !== 0 ||
    stats.total_connections !== 0 ||
    (stats.distinct_connection_ids ?? []).length !== 0 ||
    !allRoutesZero
  ) {
    console.error(`fixture stats were not reset: ${input}`);
    process.exit(1);
  }
});
EOF
}

assert_fixture_unknown_routes_ignored() {
  local stats_json

  log_step "Checking fixture ignores untracked routes for pooling stats"
  fixture_request_expect_status GET /test/unknown 404 >/dev/null
  stats_json="$(fetch_fixture_stats)"
  printf '%s' "$stats_json" | node - <<'EOF'
let input = "";

process.stdin.on("data", (chunk) => {
  input += chunk;
});

process.stdin.on("end", () => {
  const stats = JSON.parse(input);
  const routeCounts = Object.values(stats.routes ?? {});
  const allRoutesZero = routeCounts.every((count) => count === 0);

  if (
    stats.total_requests !== 0 ||
    stats.total_connections !== 0 ||
    (stats.distinct_connection_ids ?? []).length !== 0 ||
    !allRoutesZero
  ) {
    console.error(`untracked fixture routes polluted stats: ${input}`);
    process.exit(1);
  }
});
EOF
}

run_pooling_burst() {
  local broker_url="$1"
  local username="$2"
  local password="$3"
  shift 3

  log_step "Generating pooling burst via $broker_url with ${pooling_client_count} clients"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-burst \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_COUNT="$pooling_client_count" \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME="$username" \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD="$password" \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic \
    -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=pool-check \
    "$@"
}

assert_pooling_stats() {
  local backend_kind="$1"
  local stats_json

  stats_json="$(fetch_fixture_stats)"
  printf '%s' "$stats_json" | node - "$backend_kind" "$pooling_min_requests" "$pooling_min_reuse_ratio" <<'EOF'
let input = "";

process.stdin.on("data", (chunk) => {
  input += chunk;
});

process.stdin.on("end", () => {
  const backendKind = process.argv[2];
  const minRequests = Number(process.argv[3]);
  const minReuseRatio = Number(process.argv[4]);
  const stats = JSON.parse(input);
  const userRoute = backendKind === "jwt" ? "/jwt/user" : "/http/user";
  const aclRoute = backendKind === "jwt" ? "/jwt/acl" : "/http/acl";
  const userCount = stats.routes?.[userRoute] ?? 0;
  const aclCount = stats.routes?.[aclRoute] ?? 0;
  const requestCount = stats.total_requests ?? 0;
  const connectionCount = stats.total_connections ?? 0;
  const reuseRatio = connectionCount > 0 ? requestCount / connectionCount : 0;

  if (userCount < 1) {
    console.error(`missing ${userRoute} traffic: ${input}`);
    process.exit(1);
  }

  if (aclCount < 1) {
    console.error(`missing ${aclRoute} traffic: ${input}`);
    process.exit(1);
  }

  if (requestCount < minRequests) {
    console.error(`too few backend requests for pooling assertion: ${input}`);
    process.exit(1);
  }

  if (connectionCount < 1) {
    console.error(`fixture saw no backend connections: ${input}`);
    process.exit(1);
  }

  if (requestCount <= connectionCount) {
    console.error(`no connection reuse detected: ${input}`);
    process.exit(1);
  }

  if (reuseRatio < minReuseRatio) {
    console.error(`connection reuse ratio ${reuseRatio.toFixed(2)} is below ${minReuseRatio}: ${input}`);
    process.exit(1);
  }

  console.log(
    `verified ${backendKind} pooling: ${requestCount} requests across ${connectionCount} connections (reuse ratio ${reuseRatio.toFixed(2)})`,
  );
});
EOF
}

run_cache_replay() {
  local broker_url="$1"
  local username="$2"
  local password="$3"
  local client_id="$4"
  shift 4
  local attempt

  log_step "Replaying identical publish checks via $broker_url ${cache_replay_count} times"
  for ((attempt = 1; attempt <= cache_replay_count; attempt += 1)); do
    run_mqtt_test "$broker_url" \
      -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-allow \
      -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME="$username" \
      -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD="$password" \
      -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID="$client_id" \
      -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic \
      -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=cache-check-"$attempt" \
      "$@"
  done
}

assert_cache_stats() {
  local backend_kind="$1"
  local stats_json

  stats_json="$(fetch_fixture_stats)"
  printf '%s' "$stats_json" | node - "$backend_kind" <<'EOF'
let input = "";

process.stdin.on("data", (chunk) => {
  input += chunk;
});

process.stdin.on("end", () => {
  const backendKind = process.argv[2];
  const stats = JSON.parse(input);
  const userRoute = backendKind === "jwt" ? "/jwt/user" : "/http/user";
  const aclRoute = backendKind === "jwt" ? "/jwt/acl" : "/http/acl";
  const userCount = stats.routes?.[userRoute] ?? 0;
  const aclCount = stats.routes?.[aclRoute] ?? 0;
  const totalRequests = stats.total_requests ?? 0;
  const unexpectedTraffic = Object.entries(stats.routes ?? {}).filter(
    ([path, count]) => path !== userRoute && path !== aclRoute && count !== 0,
  );

  if (userCount !== 1) {
    console.error(`expected exactly one ${userRoute} backend request after cache replay: ${input}`);
    process.exit(1);
  }

  if (aclCount !== 1) {
    console.error(`expected exactly one ${aclRoute} backend request after cache replay: ${input}`);
    process.exit(1);
  }

  if (totalRequests !== 2) {
    console.error(`expected exactly two backend requests after cache replay: ${input}`);
    process.exit(1);
  }

  if (unexpectedTraffic.length > 0) {
    console.error(`unexpected backend traffic during cache replay: ${input}`);
    process.exit(1);
  }

  console.log(`verified ${backendKind} cache replay: ${totalRequests} backend requests across repeated identical publishes`);
});
EOF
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

  cat >"$backend_ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:backend,DNS:localhost
EOF

  openssl req -newkey rsa:2048 -nodes \
    -keyout "$backend_key" \
    -out "$backend_csr" \
    -subj "/CN=backend" >/dev/null 2>&1

  openssl x509 -req \
    -in "$backend_csr" \
    -CA "$ca_cert" \
    -CAkey "$ca_key" \
    -CAserial "$ca_serial" \
    -out "$backend_cert" \
    -days 1 \
    -sha256 \
    -extfile "$backend_ext" >/dev/null 2>&1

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

expect_broker_startup_failure() {
  local expected_log_pattern="$1"

  log_step "Expecting broker startup failure"

  sleep 3

  local broker_exit_code
  broker_exit_code="$(compose ps -a -q broker | tail -1 | xargs -r docker inspect -f '{{.State.ExitCode}}' 2>/dev/null || echo "")"

  if [ -z "$broker_exit_code" ]; then
    log_step "Broker container is still running; stopping it"
    compose stop broker >/dev/null 2>&1 || true
    compose logs --no-color broker >&2 || true
    return 1
  fi

  if [ "$broker_exit_code" = "0" ]; then
    log_step "Broker exited successfully but was expected to fail"
    compose logs --no-color broker >&2 || true
    return 1
  fi

  if ! compose logs --no-color broker 2>/dev/null | grep -q "$expected_log_pattern"; then
    log_step "Broker logs did not contain expected pattern: $expected_log_pattern"
    compose logs --no-color broker >&2 || true
    return 1
  fi

  log_step "Broker startup failure confirmed (exit code $broker_exit_code, log pattern matched)"
  return 0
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
  shift

  log_step "Checking JWT-backed MQTT publish succeeds via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-allow \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic \
    -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=allowed \
    "$@"

  log_step "Checking invalid JWT token is rejected via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=connect-failure \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=wrong-token \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    "$@"

  log_step "Checking JWT-backed publish deny on denied/topic via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-deny \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=denied/topic \
    -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=denied \
    "$@"

  log_step "Checking JWT-backed subscribe allow on test/topic via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=subscribe-allow \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic \
    "$@"

  log_step "Checking JWT-backed subscribe deny on denied/topic via $broker_url"
  run_mqtt_test "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=subscribe-deny \
    -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
    -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
    -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
    -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=denied/topic \
    "$@"
}

validate_secure_jwt_mqtt() {
  local broker_url="$1"

  validate_jwt_mqtt "$broker_url" \
    -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem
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

  case "$name" in
    http-plain|http-cache|jwt-plain|jwt-cache|http-tls|http-cache-tls|http-wss|http-cache-wss|jwt-tls|jwt-cache-tls|jwt-wss|jwt-cache-wss|backend-fault-acl-500|backend-fault-auth-500|backend-fault-malformed|http-backend-tls|jwt-backend-tls)
      services=(backend broker)
      ;;
  esac

  export MOSQUITTO_RUST_AUTH_FIXTURE_FAULT_ROUTE=""
  export MOSQUITTO_RUST_AUTH_FIXTURE_FAULT_MODE=""

  case "$name" in
    backend-fault-acl-500)
      export MOSQUITTO_RUST_AUTH_FIXTURE_FAULT_ROUTE=/http/acl
      export MOSQUITTO_RUST_AUTH_FIXTURE_FAULT_MODE=500
      ;;
    backend-fault-auth-500)
      export MOSQUITTO_RUST_AUTH_FIXTURE_FAULT_ROUTE=/http/user
      export MOSQUITTO_RUST_AUTH_FIXTURE_FAULT_MODE=500
      ;;
    backend-fault-malformed)
      export MOSQUITTO_RUST_AUTH_FIXTURE_FAULT_ROUTE=/http/user
      export MOSQUITTO_RUST_AUTH_FIXTURE_FAULT_MODE=malformed-json
      ;;
  esac

  export MOSQUITTO_RUST_AUTH_FIXTURE_TLS_CERT=/certs/backend.pem
  export MOSQUITTO_RUST_AUTH_FIXTURE_TLS_KEY=/certs/backend-key.pem

  compose_up "${services[@]}"

  case "$name" in
    plain)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password
      validate_plain_mqtt mqtt://broker:1883
      log_step "Checking startup log for plugin version line"
      compose logs --no-color broker 2>/dev/null | grep -q "Plugin mosquitto-rust-auth version" || {
        log_step "Missing plugin version line in broker logs"
        compose logs --no-color broker >&2 || true
        return 1
      }
      ;;
    files-cache)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_plain_mqtt mqtt://broker:1883
      run_cache_replay mqtt://broker:1883 test_user test_password test-client
      ;;
    files-cache-sweep)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_plain_mqtt mqtt://broker:1883
        log_step "Checking startup log for cache=enabled"
        compose logs --no-color broker 2>/dev/null | grep -q "cache=enabled" || {
          log_step "Missing cache=enabled startup line in broker logs"
          compose logs --no-color broker >&2 || true
          return 1
        }
      local sweep_warnings
      sweep_warnings="$(compose logs --no-color broker 2>/dev/null | grep -c "cache_sweep_minutes" || true)"
      if [ "$sweep_warnings" != "1" ]; then
        log_step "Expected exactly 1 cache_sweep_minutes deprecation warning, got $sweep_warnings"
        compose logs --no-color broker >&2 || true
        return 1
      fi
      ;;
    bad-bool)
      expect_broker_startup_failure "invalid cache value"
      ;;
    overflow-cache-int)
      expect_broker_startup_failure "invalid auth_cache_seconds value"
      ;;
    overflow-timeout)
      expect_broker_startup_failure "invalid rust_auth_shutdown_timeout_ms value"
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
      reset_fixture_stats
      assert_fixture_stats_cleared
      assert_fixture_unknown_routes_ignored
      run_pooling_burst "$broker_url" test_user test_password
      assert_pooling_stats http
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    http-cache)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_plain_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      run_cache_replay "$broker_url" test_user test_password test-client
      assert_cache_stats http
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    jwt-plain)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_jwt_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      assert_fixture_unknown_routes_ignored
      run_pooling_burst "$broker_url" test-jwt unused
      assert_pooling_stats jwt
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    jwt-cache)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_jwt_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      run_cache_replay "$broker_url" test-jwt unused test-client
      assert_cache_stats jwt
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    http-backend-tls)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_plain_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      assert_fixture_unknown_routes_ignored
      run_pooling_burst "$broker_url" test_user test_password
      assert_pooling_stats http
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    jwt-backend-tls)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_jwt_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      assert_fixture_unknown_routes_ignored
      run_pooling_burst "$broker_url" test-jwt unused
      assert_pooling_stats jwt
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    backend-fault-acl-500)
      wait_for_broker mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      log_step "Verifying publish is denied when ACL backend returns 500"
      run_mqtt_test mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=publish-deny \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
        -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic \
        -e MOSQUITTO_RUST_AUTH_MQTT_MESSAGE=fault-test
      log_step "Verifying subscribe is denied when ACL backend returns 500"
      run_mqtt_test mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=subscribe-deny \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client \
        -e MOSQUITTO_RUST_AUTH_MQTT_TOPIC=test/topic
      ;;
    backend-fault-auth-500)
      log_step "Waiting for broker to be ready (auth will fail)"
      sleep 5
      log_step "Verifying connection is rejected when auth backend returns 500"
      run_mqtt_test mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=connect-failure \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      ;;
    backend-fault-malformed)
      log_step "Waiting for broker to be ready (auth will fail with malformed JSON)"
      sleep 5
      log_step "Verifying connection is rejected when auth backend returns malformed JSON"
      run_mqtt_test mqtt://broker:1883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_SCENARIO=connect-failure \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      ;;
    http-tls)
      wait_for_broker mqtts://broker:8883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_secure_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      assert_fixture_unknown_routes_ignored
      run_pooling_burst "$broker_url" test_user test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem
      assert_pooling_stats http
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    http-cache-tls)
      wait_for_broker mqtts://broker:8883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_secure_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      run_cache_replay "$broker_url" test_user test_password test-client \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem
      assert_cache_stats http
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    http-wss)
      wait_for_broker wss://broker:8884 \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_secure_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      assert_fixture_unknown_routes_ignored
      run_pooling_burst "$broker_url" test_user test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem
      assert_pooling_stats http
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    http-cache-wss)
      wait_for_broker wss://broker:8884 \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test_user \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=test_password \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_secure_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      run_cache_replay "$broker_url" test_user test_password test-client \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem
      assert_cache_stats http
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    jwt-tls)
      wait_for_broker mqtts://broker:8883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_secure_jwt_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      assert_fixture_unknown_routes_ignored
      run_pooling_burst "$broker_url" test-jwt unused \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem
      assert_pooling_stats jwt
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    jwt-cache-tls)
      wait_for_broker mqtts://broker:8883 \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_secure_jwt_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      run_cache_replay "$broker_url" test-jwt unused test-client \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem
      assert_cache_stats jwt
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    jwt-wss)
      wait_for_broker wss://broker:8884 \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_secure_jwt_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      assert_fixture_unknown_routes_ignored
      run_pooling_burst "$broker_url" test-jwt unused \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem
      assert_pooling_stats jwt
      reset_fixture_stats
      assert_fixture_stats_cleared
      ;;
    jwt-cache-wss)
      wait_for_broker wss://broker:8884 \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem \
        -e MOSQUITTO_RUST_AUTH_MQTT_USERNAME=test-jwt \
        -e MOSQUITTO_RUST_AUTH_MQTT_PASSWORD=unused \
        -e MOSQUITTO_RUST_AUTH_MQTT_CLIENT_ID=test-client
      validate_secure_jwt_mqtt "$broker_url"
      reset_fixture_stats
      assert_fixture_stats_cleared
      run_cache_replay "$broker_url" test-jwt unused test-client \
        -e MOSQUITTO_RUST_AUTH_MQTT_CA_FILE=/certs/ca.pem
      assert_cache_stats jwt
      reset_fixture_stats
      assert_fixture_stats_cleared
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
    run_scenario files-cache files-cache.conf plain.conf mqtt://broker:1883
    run_scenario files-cache-sweep files-cache-sweep.conf plain.conf mqtt://broker:1883
    run_scenario bad-bool bad-bool.conf plain.conf mqtt://broker:1883
    run_scenario overflow-cache-int overflow-cache-int.conf plain.conf mqtt://broker:1883
    run_scenario overflow-timeout overflow-timeout.conf plain.conf mqtt://broker:1883
    run_scenario broker-mqtt-tls files.conf tls.conf mqtts://broker:8883
    run_scenario broker-mtls-acl files-acl-only.conf mtls-acl.conf mqtts://broker:8883
    run_scenario broker-wss files.conf wss.conf wss://broker:8884
    run_scenario http-plain http.conf plain.conf mqtt://broker:1883
    run_scenario http-cache http-cache.conf plain.conf mqtt://broker:1883
    run_scenario jwt-plain jwt.conf plain.conf mqtt://broker:1883
    run_scenario jwt-cache jwt-cache.conf plain.conf mqtt://broker:1883
    run_scenario backend-fault-acl-500 http.conf plain.conf mqtt://broker:1883
    run_scenario backend-fault-auth-500 http.conf plain.conf mqtt://broker:1883
    run_scenario backend-fault-malformed http.conf plain.conf mqtt://broker:1883
    run_scenario http-backend-tls http-backend-tls.conf plain.conf mqtt://broker:1883
    run_scenario jwt-backend-tls jwt-backend-tls.conf plain.conf mqtt://broker:1883
    run_scenario http-tls http.conf tls.conf mqtts://broker:8883
    run_scenario http-cache-tls http-cache.conf tls.conf mqtts://broker:8883
    run_scenario http-wss http.conf wss.conf wss://broker:8884
    run_scenario http-cache-wss http-cache.conf wss.conf wss://broker:8884
    run_scenario jwt-tls jwt.conf tls.conf mqtts://broker:8883
    run_scenario jwt-cache-tls jwt-cache.conf tls.conf mqtts://broker:8883
    run_scenario jwt-wss jwt.conf wss.conf wss://broker:8884
    run_scenario jwt-cache-wss jwt-cache.conf wss.conf wss://broker:8884
    ;;
  plain)
    run_scenario plain files.conf plain.conf mqtt://broker:1883
    ;;
  files-cache)
    run_scenario files-cache files-cache.conf plain.conf mqtt://broker:1883
    ;;
  files-cache-sweep)
    run_scenario files-cache-sweep files-cache-sweep.conf plain.conf mqtt://broker:1883
    ;;
  bad-bool)
    run_scenario bad-bool bad-bool.conf plain.conf mqtt://broker:1883
    ;;
  overflow-cache-int)
    run_scenario overflow-cache-int overflow-cache-int.conf plain.conf mqtt://broker:1883
    ;;
  overflow-timeout)
    run_scenario overflow-timeout overflow-timeout.conf plain.conf mqtt://broker:1883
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
  http-cache)
    run_scenario http-cache http-cache.conf plain.conf mqtt://broker:1883
    ;;
  jwt-plain)
    run_scenario jwt-plain jwt.conf plain.conf mqtt://broker:1883
    ;;
  jwt-cache)
    run_scenario jwt-cache jwt-cache.conf plain.conf mqtt://broker:1883
    ;;
  backend-fault-acl-500)
    run_scenario backend-fault-acl-500 http.conf plain.conf mqtt://broker:1883
    ;;
  backend-fault-auth-500)
    run_scenario backend-fault-auth-500 http.conf plain.conf mqtt://broker:1883
    ;;
  backend-fault-malformed)
    run_scenario backend-fault-malformed http.conf plain.conf mqtt://broker:1883
    ;;
  http-backend-tls)
    run_scenario http-backend-tls http-backend-tls.conf plain.conf mqtt://broker:1883
    ;;
  jwt-backend-tls)
    run_scenario jwt-backend-tls jwt-backend-tls.conf plain.conf mqtt://broker:1883
    ;;
  http-tls)
    run_scenario http-tls http.conf tls.conf mqtts://broker:8883
    ;;
  http-cache-tls)
    run_scenario http-cache-tls http-cache.conf tls.conf mqtts://broker:8883
    ;;
  http-wss)
    run_scenario http-wss http.conf wss.conf wss://broker:8884
    ;;
  http-cache-wss)
    run_scenario http-cache-wss http-cache.conf wss.conf wss://broker:8884
    ;;
  jwt-tls)
    run_scenario jwt-tls jwt.conf tls.conf mqtts://broker:8883
    ;;
  jwt-cache-tls)
    run_scenario jwt-cache-tls jwt-cache.conf tls.conf mqtts://broker:8883
    ;;
  jwt-wss)
    run_scenario jwt-wss jwt.conf wss.conf wss://broker:8884
    ;;
  jwt-cache-wss)
    run_scenario jwt-cache-wss jwt-cache.conf wss.conf wss://broker:8884
    ;;
  *)
    echo "unknown scenario: $scenario_arg" >&2
    exit 1
    ;;
esac

log_step "Compose validation passed after $(( $(date +%s) - validation_started_at ))s"