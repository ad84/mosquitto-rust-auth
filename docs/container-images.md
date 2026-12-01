# Building and publishing container images

Maintainer notes for the broker images. Everyday users only need the
[Quick start](../README.md#quick-start-docker) in the README.

All targets use Docker by default. Set `CONTAINER_CLI=podman` on any Make
command to use Podman instead.

## Local image

```sh
make docker-broker
```

Builds `mosquitto-rust-auth:dev` from the `broker` stage of the
[`Dockerfile`](../Dockerfile): the official `eclipse-mosquitto` Alpine image
with the plugin at `/mosquitto/mosquitto-rust-auth.so`.

## ARM64 OCI image with Podman

```sh
make podman-build
podman image inspect mosquitto-rust-auth:arm64 \
  --format 'architecture={{.Architecture}} os={{.Os}}'
```

Always builds `linux/arm64` in OCI format, which suits ARM64 devices that run
OCI containers (for example MikroTik routers). Override `PODMAN_IMAGE` to change
the local tag.

The [`arm64/`](../arm64) scripts export images as archives, copy them to a
remote ARM64 host, and run the integration scenarios there.

## Multi-platform image

```sh
make docker-multiarch
```

Builds `linux/amd64`, `linux/arm64`, and `linux/arm/v6` into a local OCI
archive at `target/mosquitto-rust-auth-<version>.oci.tar`, without pushing
anything. The version comes from `Cargo.toml`. The upstream Mosquitto image
publishes 32-bit ARM as ARMv6, which also runs on ARMv7 hardware.

## Publishing

```sh
make docker-publish
docker buildx imagetools inspect docker.io/ad84/mosquitto-rust-auth:latest
```

Pushes `<version>` and `latest` tags to `docker.io/ad84/mosquitto-rust-auth`.
The logged-in registry account needs push access to that repository.
Publishing is always a deliberate, manual step.

Override `DOCKERHUB_IMAGE`, `IMAGE_VERSION`, `IMAGE_PLATFORMS`, `OCI_ARCHIVE`,
or `VCS_REF` on the Make command as needed.
