#!/bin/sh
# Regression test for legacy mount backend nested submount restrictions: when
# mount_setattr(2) is unavailable and a nested submount cannot be re-flagged
# through the /proc/self/mountinfo fallback, a mandatory bind mount must fail
# closed instead of leaving the nested mount unrestrained.
# Requires Linux, root/CAP_SYS_ADMIN, and a usable mount namespace.
set -eu

if [ "${NSJAIL_LEGACY_SUBMNT_TEST_NS:-}" != 1 ]; then
    if [ "$(uname -s)" != Linux ] || [ "$(id -u)" -ne 0 ] ||
        ! unshare --mount --propagation private true 2>/dev/null; then
        echo "SKIP: requires Linux, root/CAP_SYS_ADMIN and mount namespaces"
        exit 77
    fi
    exec unshare --mount --propagation private env NSJAIL_LEGACY_SUBMNT_TEST_NS=1 sh "$0" "$@"
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-legacy-submnt.XXXXXXXX")
src="$T/src"
cleanup() {
    umount "$src/nested" 2>/dev/null || :
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$src/nested"
printf 'nested\n' > "$src/plain-file"
mount -t tmpfs -o size=1m tmpfs "$src/nested"
printf 'nested\n' > "$src/nested/nested-file"

shim="$T/legacy_submount_fallback_shim.so"
if ! "${CC:-cc}" -shared -fPIC -O2 -Wall -Wextra -o "$shim" \
    "$script_dir/legacy_submount_fallback_shim.c" -ldl; then
    echo "FAIL: could not build legacy submount fallback shim" >&2
    exit 1
fi

preload=""
run_nsjail() {
    if [ -n "$preload" ]; then
        LD_PRELOAD="$preload" "$nsjail_bin" --experimental_mnt=old -q -Mo --rw \
            -R /usr:/usr -s /usr/lib:/lib -s /usr/lib64:/lib64 \
            --disable_clone_newuser --disable_clone_newnet \
            --disable_clone_newcgroup \
            -R "$src:/tmp/nsjail-legacy-check" -- "$@"
    else
        "$nsjail_bin" --experimental_mnt=old -q -Mo --rw \
            -R /usr:/usr -s /usr/lib:/lib -s /usr/lib64:/lib64 \
            --disable_clone_newuser --disable_clone_newnet \
            --disable_clone_newcgroup \
            -R "$src:/tmp/nsjail-legacy-check" -- "$@"
    fi
}

# Control: the recursive bind mount exposes the source's nested tmpfs.
if ! run_nsjail /usr/bin/test -f /tmp/nsjail-legacy-check/nested/nested-file; then
    echo "FAIL: control legacy recursive bind mount did not work" >&2
    exit 1
fi

# With mount_setattr unavailable and remounting the nested submount failing,
# the mandatory mount must fail closed.
preload="$shim"
if run_nsjail /usr/bin/true >"$T/fallback.log" 2>&1; then
    echo "FAIL: legacy bind mount succeeded despite nested remount failure" >&2
    cat "$T/fallback.log" >&2
    exit 1
fi
if ! grep -Fq "Failed to apply mount flags to nested mount" "$T/fallback.log"; then
    echo "FAIL: expected nested remount diagnostic, got:" >&2
    cat "$T/fallback.log" >&2
    exit 1
fi

echo "legacy_submount_failclosed_test: PASS"
