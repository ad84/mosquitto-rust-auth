#!/usr/bin/env bash

set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
crate_dir="$(CDPATH= cd -- "$script_dir/.." && pwd)"
src_dir="$crate_dir/src"

if ! command -v rg >/dev/null 2>&1; then
  echo "error: rg (ripgrep) is required for scripts/audit-rust-auth.sh" >&2
  exit 1
fi

if [ ! -d "$src_dir" ]; then
  echo "error: Rust source directory not found: $src_dir" >&2
  exit 1
fi

search_matches() {
  local pattern="$1"
  shift
  rg --line-number --no-heading --color=never "$pattern" "$@" 2>/dev/null || true
}

print_section() {
  printf '\n[%s]\n' "$1"
}

unsafe_matches="$(search_matches '\bunsafe\b' "$src_dir")"
process_matches="$(search_matches 'std::process::Command|Command::new\s*\(|tokio::process|async_process::Command|duct::cmd' "$src_dir" "$crate_dir/Cargo.toml")"
shell_matches="$(search_matches 'sh -c|bash -c|/bin/sh|/bin/bash' "$src_dir" "$crate_dir/Cargo.toml")"
eval_matches="$(search_matches '\beval\b|rhai|mlua|rlua|pyo3|cpython|boa_engine|quickjs|deno_core|wasmtime|wasmer|libloading|dlopen|dlsym|Library::new' "$src_dir" "$crate_dir/Cargo.toml")"

echo "[audit] crate: $crate_dir"

print_section "unsafe inventory"
if [ -n "$unsafe_matches" ]; then
  printf '%s\n' "$unsafe_matches"
else
  echo "none"
fi

print_section "command execution patterns"
if [ -n "$process_matches" ] || [ -n "$shell_matches" ]; then
  [ -n "$process_matches" ] && printf '%s\n' "$process_matches"
  [ -n "$shell_matches" ] && printf '%s\n' "$shell_matches"
  echo
  echo "[audit] failed: command execution or shell invocation patterns were found" >&2
  exit 1
fi
echo "none"

print_section "eval or dynamic loading patterns"
if [ -n "$eval_matches" ]; then
  printf '%s\n' "$eval_matches"
  echo
  echo "[audit] failed: eval-like or dynamic loading patterns were found" >&2
  exit 1
fi
echo "none"

echo
echo "[audit] passed: no command execution, shell invocation, eval-like, or dynamic loading patterns found"