ARG MOSQUITTO_VERSION=2.1.2

FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.95-alpine AS build_base
ARG MOSQUITTO_VERSION
ARG TARGETARCH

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
    case "$arch" in \
        amd64) rust_target=x86_64-unknown-linux-musl ;; \
        arm64) rust_target=aarch64-unknown-linux-musl ;; \
        *) echo "Unsupported TARGETARCH: $arch"; exit 1 ;; \
    esac; \
    rustup target add "$rust_target"; \
    cargo install --locked cargo-zigbuild

FROM build_base AS builder
ARG MOSQUITTO_VERSION
ARG TARGETARCH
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
    case "$arch" in \
        amd64) rust_target=x86_64-unknown-linux-musl; zig_target=x86_64-linux-musl ;; \
        arm64) rust_target=aarch64-unknown-linux-musl; zig_target=aarch64-linux-musl ;; \
        *) echo "Unsupported TARGETARCH: $arch"; exit 1 ;; \
    esac; \
    cargo zigbuild --release --target "$rust_target"; \
    zig cc \
        -target "$zig_target" \
        -shared \
        -fPIC \
        -I /tmp/mosquitto-src/include \
        -I /usr/include \
        -I /usr/include/cjson \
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

ENV LD_LIBRARY_PATH=/mosquitto/lib

RUN --mount=type=cache,target=/var/cache/apk \
    set -eux; \
    apk add --no-cache libgcc

COPY --from=builder /tmp/mosquitto-rust-auth.so /mosquitto/mosquitto-rust-auth.so

COPY docker/mosquitto.conf /mosquitto/config/mosquitto.conf

EXPOSE 1883
CMD ["mosquitto", "-c", "/mosquitto/config/mosquitto.conf"]
