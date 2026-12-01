#!/bin/sh
set -eu

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
project_dir="$(CDPATH= cd -- "$script_dir/.." && pwd)"
artifact_dir="${ARTIFACT_DIR:-$script_dir/artifacts}"

ssh_target="${PI_SSH_TARGET:-}"
remote_base="${PI_REMOTE_BASE:-~/mosquitto-rust-auth-arm64}"
ssh_port="${PI_SSH_PORT:-22}"
ssh_key="${PI_SSH_KEY:-}"

required_tars="
mosquitto-rust-auth-broker-arm64.tar
mosquitto-rust-auth-mqtt-tests-arm64.tar
"

if [ "$#" -ge 1 ] && [ -n "$1" ]; then
  ssh_target="$1"
fi

if [ "$#" -ge 2 ] && [ -n "$2" ]; then
  remote_base="$2"
fi

if [ -z "$ssh_target" ]; then
  echo "[arm64-sync] no target host: pass user@host as the first argument or set PI_SSH_TARGET" >&2
  exit 1
fi

ssh_opts="-p $ssh_port"
if [ -n "$ssh_key" ]; then
  ssh_opts="$ssh_opts -i $ssh_key"
fi

remote_project_dir="$remote_base/mosquitto-rust-auth"

missing=0
for tar_name in $required_tars; do
  if [ ! -f "$artifact_dir/$tar_name" ]; then
    echo "[arm64-sync] missing required artifact: $artifact_dir/$tar_name" >&2
    missing=1
  fi
done

if [ "$missing" -ne 0 ]; then
  echo "[arm64-sync] build artifacts first:" >&2
  echo "[arm64-sync]   ./build-images.sh" >&2
  exit 1
fi

# shellcheck disable=SC2086
ssh $ssh_opts "$ssh_target" "mkdir -p $remote_project_dir/arm64/artifacts"

echo "[arm64-sync] rsync mosquitto-rust-auth tree"
rsync -az --delete \
  --exclude '.git' \
  --exclude 'target' \
  --exclude 'mqtt-tests/node_modules' \
  --exclude 'arm64/artifacts/*.tar' \
  -e "ssh $ssh_opts" \
  "$project_dir/" "$ssh_target:$remote_project_dir/"

echo "[arm64-sync] rsync image tar artifacts"
rsync -az --delete \
  -e "ssh $ssh_opts" \
  "$artifact_dir/" "$ssh_target:$remote_project_dir/arm64/artifacts/"

echo "[arm64-sync] remote path: $ssh_target:$remote_project_dir"
echo "[arm64-sync] synced source and image tar files; remote Docker images are unchanged until you load them"
echo "[arm64-sync] next: ssh $ssh_target 'cd $remote_project_dir/arm64 && ./docker-load-images.sh && ./run-scenario.sh plain'"
