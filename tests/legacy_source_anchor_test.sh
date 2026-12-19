#!/bin/sh
# Regression test for legacy mount backend bind source anchoring: the legacy
# backend must fail closed when the O_PATH source descriptor cannot be opened
# or when /proc/self/fd is unavailable to name the anchored descriptor, rather
# than re-resolving the source path after validation.
# Requires Linux, root/CAP_SYS_ADMIN, and a usable mount namespace.
set -eu

if [ "${NSJAIL_LEGACY_SOURCE_TEST_NS:-}" != 1 ]; then
    if [ "$(uname -s)" != Linux ] || [ "$(id -u)" -ne 0 ] ||
        ! unshare --mount --propagation private true 2>/dev/null; then
        echo "SKIP: requires Linux, root/CAP_SYS_ADMIN and mount namespaces"
        exit 77
    fi
    exec unshare --mount --propagation private env NSJAIL_LEGACY_SOURCE_TEST_NS=1 sh "$0" "$@"
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-legacy-source.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

src="$T/src"
mkdir -p "$src"
printf 'anchored\n' > "$src/marker"

shim="$T/legacy_source_anchor_shim.so"
if ! "${CC:-cc}" -shared -fPIC -O2 -Wall -Wextra -o "$shim" \
    "$script_dir/legacy_source_anchor_shim.c" -ldl; then
    echo "FAIL: could not build legacy source anchor shim" >&2
    exit 1
fi

preload=""
test_mode=""
run_nsjail() {
    if [ -n "$preload" ]; then
        NSJAIL_LEGACY_SOURCE_ANCHOR_TEST="$test_mode" LD_PRELOAD="$preload" \
            "$nsjail_bin" --experimental_mnt=old -q -Mo --rw \
            -R /usr:/usr -s /usr/lib:/lib -s /usr/lib64:/lib64 \
            --disable_clone_newuser --disable_clone_newnet \
            --disable_clone_newcgroup \
            -R "$src:/tmp/nsjail-legacy-source-check" -- "$@"
    else
        "$nsjail_bin" --experimental_mnt=old -q -Mo --rw \
            -R /usr:/usr -s /usr/lib:/lib -s /usr/lib64:/lib64 \
            --disable_clone_newuser --disable_clone_newnet \
            --disable_clone_newcgroup \
            -R "$src:/tmp/nsjail-legacy-source-check" -- "$@"
    fi
}

# Control: a normal legacy bind mount works and exposes the marker file.
if ! run_nsjail /usr/bin/test -f /tmp/nsjail-legacy-source-check/marker; then
    echo "FAIL: control legacy bind mount did not work" >&2
    exit 1
fi

# Force an anchoring failure and require nsjail to fail closed.
preload="$shim"
check_rejected() {
    mode="$1"
    expected="$2"
    test_mode="$mode"
    log="$T/$mode.log"
    if run_nsjail /usr/bin/true >"$log" 2>&1; then
        echo "FAIL: legacy bind mount succeeded with anchoring failure mode '$mode'" >&2
        cat "$log" >&2
        exit 1
    fi
    if ! grep -Fq "$expected" "$log"; then
        echo "FAIL: expected diagnostic for mode '$mode' not found, got:" >&2
        cat "$log" >&2
        exit 1
    fi
}

check_rejected fail_open "Failed to prepare mandatory mount point"
check_rejected no_proc "Refusing to bind mount source without /proc/self/fd"

echo "legacy_source_anchor_test: PASS"
