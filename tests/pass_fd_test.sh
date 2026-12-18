#!/bin/sh
# Regression tests for --pass_fd / pass_fd handling.
# Ensures that a --pass_fd N for an FD the caller did not open never makes the
# sandboxee inherit an nsjail-internal descriptor (log file, seccomp policy
# file, parent/child sync socketpair), while FDs actually opened by the caller
# are still passed through.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi
case "$nsjail_bin" in
    /*) ;;
    *) nsjail_bin="$(pwd)/$nsjail_bin" ;;
esac

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-pass-fd.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

# Disable namespace creation so the tests run unprivileged (including on
# kernels with apparmor_restrict_unprivileged_userns=1) and as root alike.
NONS="--disable_clone_newuser --disable_clone_newns --disable_clone_newnet --disable_clone_newpid --disable_clone_newipc --disable_clone_newuts --disable_clone_newcgroup --disable_proc"

printf 'DEFAULT ALLOW\n' > "$T/allow.kafel"
printf 'caller-fd-3\n' > "$T/caller.txt"

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# 1. Positive: an FD opened by the caller and passed with --pass_fd is
#    inherited and readable by the sandboxee.
out=$(exec 3< "$T/caller.txt"; "$nsjail_bin" -Mo $NONS --pass_fd 3 -- \
    /bin/sh -c 'cat <&3' 2>/dev/null) || fail "caller-opened --pass_fd 3 was not usable by the sandboxee"
[ "$out" = "caller-fd-3" ] || fail "caller-opened --pass_fd 3 delivered unexpected content: '$out'"

# 2. Negative (--log): an unopened --pass_fd 3 must not expose the log file.
printf 'ORIGINAL\n' > "$T/host.log"
(
    exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
    "$nsjail_bin" -Mo $NONS --pass_fd 3 --log "$T/host.log" -- \
        /bin/sh -c 'echo INJECTED >&3' >/dev/null 2>&1 || true
)
if grep -q INJECTED "$T/host.log"; then
    fail "unopened --pass_fd 3 exposed the --log file to the sandboxee"
fi

# 3. Negative (-P): an unopened --pass_fd 4 must not expose the seccomp policy file.
out=$(
    exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
    "$nsjail_bin" -Mo $NONS --pass_fd 4 -P "$T/allow.kafel" -- \
        /bin/sh -c 'if [ -e /proc/self/fd/4 ]; then readlink /proc/self/fd/4; fi' 2>/dev/null
) || fail "nsjail failed to run with -P and unopened --pass_fd 4"
[ -z "$out" ] || fail "unopened --pass_fd 4 exposed FD 4 ('$out') to the sandboxee"

# 4. Negative (sync socketpair): an unopened --pass_fd 4 must not leak the
#    parent/child sync socketpair, so --time_limit is still enforced.
start=$(date +%s)
rc=0
(
    exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-
    "$nsjail_bin" -Mo $NONS --pass_fd 4 --time_limit 2 -- /bin/sleep 8 >/dev/null 2>&1
) || rc=$?
end=$(date +%s)
elapsed=$((end - start))
[ "$rc" -ne 0 ] || fail "--time_limit 2 did not terminate the child (exit $rc)"
[ "$elapsed" -lt 5 ] || fail "--time_limit 2 took ${elapsed}s with unopened --pass_fd 4 (sync socketpair leaked?)"

echo "PASS: pass_fd_test"
