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

collect_unsafe_inventory() {
  local rust_files=()
  mapfile -t rust_files < <(rg --files "$src_dir" -g '*.rs' | sort)

  if [ "${#rust_files[@]}" -eq 0 ]; then
    return 0
  fi

  awk '
    function count_char(text, char, copy) {
      copy = text
      return gsub(char, "", copy)
    }

    BEGIN {
      pending_test_attr = 0
      test_depth = 0
      brace_depth = 0
    }

    FNR == 1 {
      pending_test_attr = 0
      test_depth = 0
      brace_depth = 0
    }

    {
      line = $0
      opens = count_char(line, "{")
      closes = count_char(line, "}")

      if (line ~ /^[[:space:]]*#\[cfg\(test\)\][[:space:]]*$/) {
        pending_test_attr = 1
      } else if (pending_test_attr && line ~ /\{/) {
        test_depth = brace_depth + opens - closes
        pending_test_attr = 0
      }

      if (line ~ /(unsafe[[:space:]]+(impl|extern|fn)|unsafe[[:space:]]*\{)/) {
        if (test_depth > 0) {
          category = "test-only"
        } else if (FILENAME ~ /\/src\/(lib|config|ffi)\.rs$/) {
          category = "expected-ffi-boundary"
        } else {
          category = "unexpected-production"
        }

        print category "|" FILENAME ":" FNR ":" line
      }

      brace_depth += opens - closes

      if (test_depth > 0 && brace_depth < test_depth) {
        test_depth = 0
      }
    }
  ' "${rust_files[@]}"
}

extract_unsafe_category() {
  local category="$1"
  local inventory="$2"

  printf '%s\n' "$inventory" | awk -F'|' -v category="$category" '$1 == category { sub(/^[^|]*\|/, ""); print }'
}

print_section() {
  printf '\n[%s]\n' "$1"
}

unsafe_inventory="$(collect_unsafe_inventory)"
expected_boundary_unsafe_matches="$(extract_unsafe_category 'expected-ffi-boundary' "$unsafe_inventory")"
test_only_unsafe_matches="$(extract_unsafe_category 'test-only' "$unsafe_inventory")"
unexpected_unsafe_matches="$(extract_unsafe_category 'unexpected-production' "$unsafe_inventory")"
process_matches="$(search_matches 'std::process::Command|Command::new\s*\(|tokio::process|async_process::Command|duct::cmd' "$src_dir" "$crate_dir/Cargo.toml")"
shell_matches="$(search_matches 'sh -c|bash -c|/bin/sh|/bin/bash' "$src_dir" "$crate_dir/Cargo.toml")"
eval_matches="$(search_matches '\beval\b|rhai|mlua|rlua|pyo3|cpython|boa_engine|quickjs|deno_core|wasmtime|wasmer|libloading|dlopen|dlsym|Library::new' "$src_dir" "$crate_dir/Cargo.toml")"

echo "[audit] crate: $crate_dir"

print_section "unsafe inventory / expected ffi boundary"
if [ -n "$expected_boundary_unsafe_matches" ]; then
  printf '%s\n' "$expected_boundary_unsafe_matches"
else
  echo "none"
fi

print_section "unsafe inventory / test-only"
if [ -n "$test_only_unsafe_matches" ]; then
  printf '%s\n' "$test_only_unsafe_matches"
else
  echo "none"
fi

print_section "unsafe inventory / unexpected production"
if [ -n "$unexpected_unsafe_matches" ]; then
  printf '%s\n' "$unexpected_unsafe_matches"
  echo
  echo "[audit] failed: unexpected production unsafe patterns were found" >&2
  exit 1
fi
echo "none"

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
echo "[audit] passed: only expected ffi-boundary unsafe remains, with no unexpected production unsafe, command execution, shell invocation, eval-like, or dynamic loading patterns found"