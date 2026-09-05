ARG MOSQUITTO_VERSION=2.1.2
ARG IMAGE_VERSION=dev
ARG VCS_REF=unknown

FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.98-alpine AS build_base
ARG MOSQUITTO_VERSION
ARG TARGETARCH
ARG TARGETVARIANT

RUN --mount=type=cache,target=/var/cache/apk \
    set -eux; \
    apk add --no-cache \
        build-base \
        ca-certificates \
        cjson-dev \
        pkgconf \
        tar \
        wget \
        zig

RUN --mount=type=cache,target=/usr/local/cargo/registry/cache \
    --mount=type=cache,target=/usr/local/cargo/registry/index \
    --mount=type=cache,target=/usr/local/cargo/git/db \
    set -eux; \
    arch="${TARGETARCH:-}"; \
    if [ -z "$arch" ]; then \
        case "$(uname -m)" in \
            x86_64) arch=amd64 ;; \
            aarch64|arm64) arch=arm64 ;; \
            *) echo "Unsupported build host architecture: $(uname -m)"; exit 1 ;; \
        esac; \
    fi; \
    case "$arch/${TARGETVARIANT:-}" in \
        amd64/) rust_target=x86_64-unknown-linux-musl ;; \
        arm64/|arm64/v8) rust_target=aarch64-unknown-linux-musl ;; \
        arm/v6) rust_target=arm-unknown-linux-musleabihf ;; \
        *) echo "Unsupported target architecture: $arch/${TARGETVARIANT:-}"; exit 1 ;; \
    esac; \
    rustup target add "$rust_target"; \
    cargo install --locked cargo-zigbuild

FROM build_base AS builder
ARG MOSQUITTO_VERSION
ARG TARGETARCH
ARG TARGETVARIANT
WORKDIR /src

COPY Cargo.toml Cargo.lock build.rs ./
COPY src/lib.rs ./src/lib.rs

RUN --mount=type=cache,target=/usr/local/cargo/registry/cache \
    --mount=type=cache,target=/usr/local/cargo/registry/index \
    --mount=type=cache,target=/usr/local/cargo/git/db \
    set -eux; \
    cargo fetch --locked

RUN set -eux; \
    wget -O /tmp/mosquitto-src.tar.gz "https://github.com/eclipse-mosquitto/mosquitto/archive/refs/tags/v${MOSQUITTO_VERSION}.tar.gz"; \
    mkdir -p /tmp/mosquitto-src; \
    tar -xzf /tmp/mosquitto-src.tar.gz -C /tmp/mosquitto-src --strip-components=1

COPY src ./src
COPY c-shim ./c-shim

RUN --mount=type=cache,target=/usr/local/cargo/registry/cache \
    --mount=type=cache,target=/usr/local/cargo/registry/index \
    --mount=type=cache,target=/usr/local/cargo/git/db \
    --mount=type=cache,target=/src/target \
    set -eux; \
    arch="${TARGETARCH:-}"; \
    if [ -z "$arch" ]; then \
        case "$(uname -m)" in \
            x86_64) arch=amd64 ;; \
            aarch64|arm64) arch=arm64 ;; \
            *) echo "Unsupported build host architecture: $(uname -m)"; exit 1 ;; \
        esac; \
    fi; \
    case "$arch/${TARGETVARIANT:-}" in \
        amd64/) rust_target=x86_64-unknown-linux-musl; zig_target=x86_64-linux-musl ;; \
        arm64/|arm64/v8) rust_target=aarch64-unknown-linux-musl; zig_target=aarch64-linux-musl ;; \
        arm/v6) rust_target=arm-unknown-linux-musleabihf; zig_target=arm-linux-musleabihf ;; \
        *) echo "Unsupported target architecture: $arch/${TARGETVARIANT:-}"; exit 1 ;; \
    esac; \
    cargo zigbuild --release --target "$rust_target"; \
    mkdir -p /tmp/target-include/cjson; \
    cp /usr/include/cjson/cJSON.h /tmp/target-include/cjson/cJSON.h; \
    # Optimize the C shim while retaining undefined-behavior and stack checks.
    zig cc \
        -target "$zig_target" \
        -O2 -fsanitize=undefined -fstack-protector-strong \
        -shared \
        -fPIC \
        -I /tmp/mosquitto-src/include \
        -I /tmp/target-include \
        c-shim/plugin.c \
        "target/$rust_target/release/libmosquitto_rust_auth.a" \
        -Wl,--no-as-needed \
        -lgcc_s \
        -Wl,--as-needed \
        -lc \
        -lm \
        -lpthread \
        -o /tmp/mosquitto-rust-auth.so

FROM docker.io/library/eclipse-mosquitto:${MOSQUITTO_VERSION}-alpine AS broker
ARG MOSQUITTO_VERSION
ARG IMAGE_VERSION
ARG VCS_REF

LABEL org.opencontainers.image.title="mosquitto-rust-auth" \
    org.opencontainers.image.description="Mosquitto authentication and authorization plugin written in Rust" \
    org.opencontainers.image.source="https://github.com/ad84/mosquitto-rust-auth" \
    org.opencontainers.image.licenses="MIT OR Apache-2.0" \
    org.opencontainers.image.version="$IMAGE_VERSION" \
    org.opencontainers.image.revision="$VCS_REF"

ENV LD_LIBRARY_PATH=/mosquitto/lib

RUN --mount=type=cache,target=/var/cache/apk \
    set -eux; \
    apk add --no-cache libgcc

COPY --from=builder /tmp/mosquitto-rust-auth.so /mosquitto/mosquitto-rust-auth.so

COPY docker/mosquitto.conf /mosquitto/config/mosquitto.conf

EXPOSE 1883
CMD ["mosquitto", "-c", "/mosquitto/config/mosquitto.conf"]
