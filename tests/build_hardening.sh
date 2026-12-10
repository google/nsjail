#!/bin/sh
# Verifies that the hardening the Makefile enables reached the linked binary.
# Usage: build_hardening.sh <path to nsjail> "<HARDEN_CXXFLAGS>"
set -eu

bin=${1:-./nsjail}
harden_cxxflags=${2:-}

fail() {
    echo "FAIL: $1" >&2
    exit 1
}

[ -x "$bin" ] || fail "nsjail binary not found at '$bin'"
for tool in readelf nm; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "SKIP: $tool is not available to inspect the binary"
        exit 77
    fi
done

# Full RELRO: a GNU_RELRO segment plus immediate binding, so the GOT is read-only.
readelf -lWd "$bin" | grep -q 'GNU_RELRO' || fail "no GNU_RELRO segment"
readelf -lWd "$bin" | grep -q 'BIND_NOW' || fail "not linked with immediate binding (BIND_NOW)"

# Stack protector: canary checks reference the failure handler or the guard variable.
nm "$bin" | grep -q -E '__stack_chk_fail|__stack_chk_guard' || fail "no stack protector references"

# Fortified calls exist only when the Makefile enabled FORTIFY for this toolchain.
case "$harden_cxxflags" in
    *_FORTIFY_SOURCE=*)
        nm -D "$bin" | grep -q '_chk@' || fail "FORTIFY is enabled but no fortified call was emitted"
        ;;
    *)
        echo "note: FORTIFY not enabled by the Makefile for this toolchain"
        ;;
esac

echo "build_hardening_test: passed"
