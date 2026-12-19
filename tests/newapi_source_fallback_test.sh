#!/bin/sh
# Regression test for new mount API bind source anchoring: if the anchored
# O_PATH source descriptor cannot be cloned and no fd magic-link fallback is
# available, nsjail must fail the mandatory mount instead of re-resolving the
# source path.
# Requires Linux >= 6.3, root/CAP_SYS_ADMIN, and a usable mount namespace.
set -eu

if [ "${NSJAIL_NEWAPI_FALLBACK_TEST_NS:-}" != 1 ]; then
    if [ "$(uname -s)" != Linux ] || [ "$(id -u)" -ne 0 ] ||
        ! unshare --mount --propagation private true 2>/dev/null; then
        echo "SKIP: requires Linux, root/CAP_SYS_ADMIN and mount namespaces"
        exit 77
    fi
    kernel_major=$(uname -r | cut -d. -f1 | sed 's/[^0-9].*//')
    kernel_minor=$(uname -r | cut -d. -f2 | sed 's/[^0-9].*//')
    if [ "$kernel_major" -lt 6 ] ||
        { [ "$kernel_major" -eq 6 ] && [ "$kernel_minor" -lt 3 ]; }; then
        echo "SKIP: requires Linux >= 6.3"
        exit 77
    fi
    nsjail_probe_bin=${1:-./nsjail}
    if [ -x "$nsjail_probe_bin" ]; then
        newapi_probe_err=$(LC_ALL=C "$nsjail_probe_bin" --experimental_mnt=new -Mo \
            --chroot / --user 99999 --group 99999 --disable_proc -- /bin/true 2>&1 || true)
        if printf '%s\n' "$newapi_probe_err" | grep -Fq "fsopen('tmpfs'): Function not implemented"; then
            echo "SKIP: fsopen(2) returned ENOSYS"
            exit 77
        fi
    fi
    exec unshare --mount --propagation private env NSJAIL_NEWAPI_FALLBACK_TEST_NS=1 sh "$0" "$@"
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-newapi-fallback.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

src="$T/src"
mkdir -p "$src"
printf 'anchored\n' > "$src/marker"

shim="$T/open_tree_fallback_shim.so"
if ! "${CC:-cc}" -shared -fPIC -O2 -Wall -Wextra -o "$shim" \
    "$script_dir/open_tree_fallback_shim.c" -ldl; then
    echo "FAIL: could not build open_tree fallback shim" >&2
    exit 1
fi

preload=""
run_nsjail() {
    if [ -n "$preload" ]; then
        LD_PRELOAD="$preload" "$nsjail_bin" --experimental_mnt=new -q -Mo --rw \
            -R /usr:/usr -s /usr/lib:/lib -s /usr/lib64:/lib64 \
            --disable_clone_newuser --disable_clone_newnet \
            --disable_clone_newcgroup \
            -R "$src:/tmp/nsjail-newapi-source-check" -- "$@"
    else
        "$nsjail_bin" --experimental_mnt=new -q -Mo --rw \
            -R /usr:/usr -s /usr/lib:/lib -s /usr/lib64:/lib64 \
            --disable_clone_newuser --disable_clone_newnet \
            --disable_clone_newcgroup \
            -R "$src:/tmp/nsjail-newapi-source-check" -- "$@"
    fi
}

# Control: a normal bind mount works and exposes the source marker file.
if ! run_nsjail /usr/bin/test -f /tmp/nsjail-newapi-source-check/marker; then
    echo "FAIL: control bind mount did not work" >&2
    exit 1
fi

# With fd-based open_tree(2) and the /proc/self/fd fallback both unavailable,
# the anchored source cannot be cloned. The mandatory mount must fail closed.
preload="$shim"
if run_nsjail /usr/bin/true >"$T/fallback.log" 2>&1; then
    echo "FAIL: bind mount succeeded by re-resolving the source path" >&2
    cat "$T/fallback.log" >&2
    exit 1
fi
if ! grep -Fq "refusing to fall back to unverified source path" "$T/fallback.log"; then
    echo "FAIL: expected fail-closed open_tree diagnostic, got:" >&2
    cat "$T/fallback.log" >&2
    exit 1
fi

echo "newapi_source_fallback_test: PASS"
