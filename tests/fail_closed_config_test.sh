#!/bin/sh
# Regression tests: explicit sandbox settings that cannot be applied or
# validated must fail closed instead of being silently ignored.
#  - --pass_fd / pass_fd naming a descriptor the launcher never opened
#    (the number would be reused by nsjail's own log/listen/supervisor
#    descriptor and leak that internal descriptor into the jail)
#  - --log_fd naming a descriptor that is not open
#  - out-of-range --nice_level (CLI and config)
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-fail-closed.XXXXXXXX")
cleanup() { rm -rf "$T"; }
trap cleanup EXIT HUP INT TERM

common="-q -Mo --chroot / --disable_clone_newcgroup --disable_proc"

expect_fail() {
    desc=$1; shift
    if "$@" >/dev/null 2>&1; then
        echo "FAIL: $desc unexpectedly succeeded" >&2
        exit 1
    fi
    echo "ok (rejected): $desc"
}

# Descriptor 3 is not opened by this script; nsjail must not hand its own
# log descriptor to the jail under that number.
expect_fail "pass_fd for unopened fd 3" \
    "$nsjail_bin" $common -l "$T/log.txt" --pass_fd 3 -- /bin/true
if grep -q "SANDBOXEE" "$T/log.txt" 2>/dev/null; then
    echo "FAIL: sandboxee wrote into the log file" >&2
    exit 1
fi

# A descriptor the launcher really opened is still passed through.
"$nsjail_bin" $common --pass_fd 3 -- /bin/sh -c 'test -e /proc/self/fd/3' 3</dev/null
echo "ok (accepted): pass_fd for opened fd 3"

expect_fail "log_fd for unopened fd 99" \
    "$nsjail_bin" $common --log_fd 99 -- /bin/true
expect_fail "nice_level out of range" \
    "$nsjail_bin" $common --nice_level 99 -- /bin/true

cat > "$T/passfd.cfg" <<'EOF'
mode: ONCE
clone_newcgroup: false
mount_proc: false
pass_fd: 3
exec_bin { path: "/bin/true" }
mount { src: "/" dst: "/" is_bind: true rw: false }
EOF
expect_fail "pass_fd for unopened fd in config" "$nsjail_bin" -q -C "$T/passfd.cfg"

# Positive control: a plain jail still runs.
"$nsjail_bin" $common -- /bin/true
echo "PASS: fail_closed_config_test"
