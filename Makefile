.DEFAULT_GOAL := build

SHELL := /bin/sh

BUILD_SCRIPT := scripts/build-plugin.sh
AUDIT_SCRIPT := scripts/audit-rust-auth.sh
AUDIT_SCRIPT_PY := scripts/audit_rust_auth.py
SCENARIO_SCRIPT := docker-tests/run-scenario.sh
ARM64_SCENARIO_SCRIPT := arm64/run-scenario.sh

CONTAINER_CLI ?= docker

BROKER_IMAGE ?= mosquitto-rust-auth:dev
PODMAN_IMAGE ?= mosquitto-rust-auth:arm64
FILES_TEST_IMAGE ?= mosquitto-rust-auth-files-test:dev
BACKEND_FIXTURE_IMAGE ?= mosquitto-rust-auth-backend-fixture:dev
MQTT_TESTS_IMAGE ?= mosquitto-rust-auth-mqtt-tests:dev

DOCKERHUB_IMAGE ?= docker.io/ad84/mosquitto-rust-auth
IMAGE_VERSION ?= $(shell sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)
IMAGE_PLATFORMS ?= linux/amd64,linux/arm64,linux/arm/v6
OCI_ARCHIVE ?= target/mosquitto-rust-auth-$(IMAGE_VERSION).oci.tar
VCS_REF ?= $(shell git rev-parse --verify HEAD 2>/dev/null || echo unknown)

SCENARIO ?= plain

.PHONY: build
build:
	sh $(BUILD_SCRIPT)

.PHONY: build-config
build-config:
	sh $(BUILD_SCRIPT) --print-config

.PHONY: test
test:
	cargo test

.PHONY: audit
audit:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test
	bash $(AUDIT_SCRIPT)

# Temporary alongside audit-rust-auth.sh until cutover; adds deny(unsafe_code) coverage checks.
.PHONY: audit-py
audit-py:
	cargo fmt --check
	cargo clippy --all-targets -- -D warnings
	cargo test
	python3 $(AUDIT_SCRIPT_PY)

.PHONY: audit-deps
audit-deps:
	@if cargo audit --version >/dev/null 2>&1; then \
		cargo audit; \
	else \
		echo "optional: install cargo-audit with: cargo install --locked cargo-audit"; \
	fi
	@if cargo outdated --version >/dev/null 2>&1; then \
		cargo outdated; \
	else \
		echo "optional: install cargo-outdated with: cargo install --locked cargo-outdated"; \
	fi

.PHONY: docker-broker
docker-broker:
	$(CONTAINER_CLI) build --target broker -t $(BROKER_IMAGE) .

.PHONY: podman-build
podman-build:
	podman build \
		--format oci \
		--platform linux/arm64 \
		--target broker \
		--build-arg IMAGE_VERSION=$(IMAGE_VERSION) \
		--build-arg VCS_REF=$(VCS_REF) \
		-t $(PODMAN_IMAGE) \
		.

.PHONY: docker-multiarch
docker-multiarch:
	mkdir -p $(dir $(OCI_ARCHIVE))
	docker buildx build \
		--platform $(IMAGE_PLATFORMS) \
		--target broker \
		--build-arg IMAGE_VERSION=$(IMAGE_VERSION) \
		--build-arg VCS_REF=$(VCS_REF) \
		-t $(DOCKERHUB_IMAGE):$(IMAGE_VERSION) \
		--output type=oci,dest=$(OCI_ARCHIVE) \
		.

.PHONY: docker-publish
docker-publish:
	docker buildx build \
		--platform $(IMAGE_PLATFORMS) \
		--target broker \
		--build-arg IMAGE_VERSION=$(IMAGE_VERSION) \
		--build-arg VCS_REF=$(VCS_REF) \
		-t $(DOCKERHUB_IMAGE):$(IMAGE_VERSION) \
		-t $(DOCKERHUB_IMAGE):latest \
		--push \
		.

.PHONY: docker-files-test
docker-files-test:
	$(CONTAINER_CLI) build -f docker-tests/Dockerfile.tests --target files-test-broker -t $(FILES_TEST_IMAGE) .

.PHONY: docker-backend-fixture
docker-backend-fixture:
	$(CONTAINER_CLI) build -f docker-tests/Dockerfile.backend-fixture -t $(BACKEND_FIXTURE_IMAGE) .

.PHONY: docker-mqtt-tests
docker-mqtt-tests:
	$(CONTAINER_CLI) build -f docker-tests/Dockerfile.mqtt-tests -t $(MQTT_TESTS_IMAGE) .

.PHONY: scenario
scenario:
	bash $(SCENARIO_SCRIPT) $(SCENARIO)

.PHONY: scenarios
scenarios:
	bash $(SCENARIO_SCRIPT) all

.PHONY: arm64-build
arm64-build:
	bash arm64/build-images.sh

.PHONY: arm64-load
arm64-load:
	bash arm64/docker-load-images.sh

.PHONY: arm64-scenario
arm64-scenario:
	bash $(ARM64_SCENARIO_SCRIPT) $(SCENARIO)

.PHONY: playground
playground:
	cd playground && docker compose up --build

.PHONY: clean
clean:
	rm -f target/x86_64-unknown-linux-gnu/release/mosquitto-rust-auth.so
	rm -f target/aarch64-unknown-linux-gnu/release/mosquitto-rust-auth.so
	rm -f target/x86_64-unknown-linux-musl/release/mosquitto-rust-auth.so
	rm -f target/aarch64-unknown-linux-musl/release/mosquitto-rust-auth.so
	rm -rf target/mosquitto-src
	rm -f arm64/artifacts/*.tar
