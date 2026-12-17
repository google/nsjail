#!/bin/sh
# Regression test for: in -Me (EXECVE) mode, unshare(CLONE_NEWPID) never moves its own
# caller into the new PID namespace (only a subsequently forked child does) - so the
# sandboxed process used to keep running in the host's PID namespace and could signal
# any other host process of the same uid by real PID. Proven here by spawning a victim
# process, then trying to signal it from inside a -Me jail by its real (host) PID.
# --disable_clone_newuser keeps this test isolated to the PID namespace behaviour only,
# since --user/--group id-mapping in -Me mode is a separate, orthogonal code path.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP: needs root for namespace setup"
    exit 77
fi

sleep 30 &
victim_pid=$!
cleanup() {
    kill "$victim_pid" 2>/dev/null || :
}
trap cleanup EXIT HUP INT TERM

set +e
"$nsjail_bin" -q -Me --disable_clone_newuser --chroot / -- /bin/kill -0 "$victim_pid"
rc=$?
set -e

if [ "$rc" -eq 0 ]; then
    echo "FAIL: -Me sandboxed process signaled a host process by its real PID (rc=$rc)" >&2
    exit 1
fi
echo "PASS: -Me sandboxed process could not signal the host victim process (rc=$rc)"
