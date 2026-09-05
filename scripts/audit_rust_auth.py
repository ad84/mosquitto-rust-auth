#!/usr/bin/env python3
"""Unsafe and code-execution audit for the Rust auth plugin.

Verifies that unsafe code only appears at the sanctioned FFI boundary
(`src/lib.rs`, `src/config.rs`, `src/ffi.rs`) or inside test modules, that all
other modules opt in to `#![deny(unsafe_code)]`, and that no command-execution,
shell-invocation, eval-like, or dynamic-loading patterns are used.

Requires Python 3.10+; uses only the standard library.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

if sys.version_info < (3, 10):
    print("error: scripts/audit_rust_auth.py requires python 3.10+", file=sys.stderr)
    sys.exit(1)

# Modules that hold the sanctioned production unsafe surface.
BOUNDARY_FILES = {"lib.rs", "config.rs", "ffi.rs"}

UNSAFE_PATTERN = re.compile(r"unsafe\s+(impl|extern|fn)|unsafe\s*\{")
PROCESS_PATTERN = re.compile(
    r"std::process::Command|Command::new\s*\(|tokio::process|async_process::Command|duct::cmd"
)
SHELL_PATTERN = re.compile(r"sh -c|bash -c|/bin/sh|/bin/bash")
EVAL_PATTERN = re.compile(
    r"\beval\b|rhai|mlua|rlua|pyo3|cpython|boa_engine|quickjs|deno_core"
    r"|wasmtime|wasmer|libloading|dlopen|dlsym|Library::new"
)
TEST_ATTR_PATTERN = re.compile(r"^\s*#\[cfg\(test\)\]\s*$")
DENY_UNSAFE_ATTR = "#![deny(unsafe_code)]"


def find_src_dir(crate_dir: Path) -> Path | None:
    src_dir = crate_dir / "src"
    return src_dir if src_dir.is_dir() else None


def classify_test_regions(lines: list[str]) -> list[bool]:
    """Mark which lines sit inside a `#[cfg(test)]` module body.

    Mirrors the brace-depth tracking of the previous awk implementation:
    a pending test attribute is claimed by the next line containing `{`,
    and the region ends once brace depth falls back below that point.
    """
    in_test: list[bool] = [False] * len(lines)
    pending_test_attr = False
    test_depth = 0
    brace_depth = 0

    for i, line in enumerate(lines):
        opens = line.count("{")
        closes = line.count("}")

        if TEST_ATTR_PATTERN.match(line):
            pending_test_attr = True
        elif pending_test_attr and "{" in line:
            test_depth = brace_depth + opens - closes
            pending_test_attr = False

        in_test[i] = test_depth > 0
        brace_depth += opens - closes

        if test_depth > 0 and brace_depth < test_depth:
            test_depth = 0

    return in_test


def collect_unsafe_inventory(src_dir: Path) -> list[tuple[str, str]]:
    """Return (category, "path:line:text") tuples for every unsafe match."""
    inventory: list[tuple[str, str]] = []

    rust_files = sorted(src_dir.rglob("*.rs"))
    for path in rust_files:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        lines = text.split("\n")
        in_test = classify_test_regions(lines)
        posix = path.as_posix()

        for i, line in enumerate(lines, start=1):
            if not UNSAFE_PATTERN.search(line):
                continue
            if in_test[i - 1]:
                category = "test-only"
            elif path.name in BOUNDARY_FILES:
                category = "expected-ffi-boundary"
            else:
                category = "unexpected-production"
            inventory.append((category, f"{posix}:{i}:{line}"))

    return inventory


def search_matches(pattern: re.Pattern[str], *targets: Path) -> list[str]:
    """Search files for a pattern, returning "path:line:text" matches.

    Mirrors `rg --line-number --no-heading` over .rs files (recursively) and
    plain files like Cargo.toml.
    """
    matches: list[str] = []
    for target in targets:
        if target.is_dir():
            files = sorted(target.rglob("*.rs"))
        elif target.is_file():
            files = [target]
        else:
            continue
        for path in files:
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            posix = path.as_posix()
            for i, line in enumerate(text.split("\n"), start=1):
                if pattern.search(line):
                    matches.append(f"{posix}:{i}:{line}")
    return matches


def check_deny_unsafe(src_dir: Path) -> list[str]:
    """Fail-safe modules that are missing the `#![deny(unsafe_code)]` lint."""
    missing: list[str] = []
    for path in sorted(src_dir.rglob("*.rs")):
        if path.name in BOUNDARY_FILES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if DENY_UNSAFE_ATTR not in text:
            missing.append(path.as_posix())
    return missing


def print_section(title: str, matches: list[str] | None = None) -> None:
    print(f"\n[{title}]")
    if matches is not None:
        for line in matches:
            print(line)


def main() -> int:
    script_dir = Path(__file__).resolve().parent
    crate_dir = script_dir.parent
    src_dir = find_src_dir(crate_dir)

    if src_dir is None:
        print(f"error: Rust source directory not found: {crate_dir / 'src'}", file=sys.stderr)
        return 1

    inventory = collect_unsafe_inventory(src_dir)
    expected_boundary = [entry for cat, entry in inventory if cat == "expected-ffi-boundary"]
    test_only = [entry for cat, entry in inventory if cat == "test-only"]
    unexpected = [entry for cat, entry in inventory if cat == "unexpected-production"]
    process_matches = search_matches(PROCESS_PATTERN, src_dir, crate_dir / "Cargo.toml")
    shell_matches = search_matches(SHELL_PATTERN, src_dir, crate_dir / "Cargo.toml")
    eval_matches = search_matches(EVAL_PATTERN, src_dir, crate_dir / "Cargo.toml")
    missing_deny = check_deny_unsafe(src_dir)

    failed = False

    print(f"[audit] crate: {crate_dir}")

    print_section("unsafe inventory / expected ffi boundary", expected_boundary or None)
    if not expected_boundary:
        print("none")

    print_section("unsafe inventory / test-only", test_only or None)
    if not test_only:
        print("none")

    print_section("unsafe inventory / unexpected production")
    if unexpected:
        for entry in unexpected:
            print(entry)
        print()
        print("[audit] failed: unexpected production unsafe patterns were found", file=sys.stderr)
        return 1
    print("none")

    print_section("command execution patterns")
    if process_matches or shell_matches:
        for entry in process_matches:
            print(entry)
        for entry in shell_matches:
            print(entry)
        print()
        print(
            "[audit] failed: command execution or shell invocation patterns were found",
            file=sys.stderr,
        )
        return 1
    print("none")

    print_section("eval or dynamic loading patterns")
    if eval_matches:
        for entry in eval_matches:
            print(entry)
        print()
        print(
            "[audit] failed: eval-like or dynamic loading patterns were found",
            file=sys.stderr,
        )
        return 1
    print("none")

    print_section("deny(unsafe_code) lint coverage")
    if missing_deny:
        for entry in missing_deny:
            print(entry)
        print()
        print(
            "[audit] failed: modules without production unsafe must contain #![deny(unsafe_code)]",
            file=sys.stderr,
        )
        return 1
    print("none")

    print()
    print(
        "[audit] passed: only expected ffi-boundary unsafe remains, with no unexpected "
        "production unsafe, command execution, shell invocation, eval-like, or dynamic "
        "loading patterns found"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())