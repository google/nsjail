#!/bin/sh
# Regression test for the --max_cpus bypass: sched_setaffinity(2) has no notion of a
# "previous, narrower mask" it only checks against cpu_possible_mask (and, if present,
# a cpuset cgroup, which --max_cpus never sets up). So the sandboxed process could always
# call sched_setaffinity() on itself again to widen straight back to every host CPU,
# silently defeating --max_cpus. The fix locks sched_setaffinity via seccomp-bpf once the
# cap has been applied. `taskset -c <all cpus> /bin/true` calls sched_setaffinity() itself,
# before exec, to prove the point without needing a dedicated helper binary.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi
if ! command -v taskset >/dev/null 2>&1; then
    echo "SKIP: taskset not available"
    exit 77
fi

ncpus=$(nproc)
if [ "$ncpus" -lt 2 ]; then
    echo "SKIP: needs at least 2 CPUs to exercise --max_cpus 1 (host has $ncpus)"
    exit 77
fi

set +e
"$nsjail_bin" -q -Mo --chroot / --user 99999 --group 99999 --max_cpus 1 -- \
    /usr/bin/taskset -c "0-$((ncpus - 1))" /bin/true
rc=$?
set -e

if [ "$rc" -eq 0 ]; then
    echo "FAIL: sandboxed process widened its own CPU affinity back past --max_cpus 1 (rc=$rc)" >&2
    exit 1
fi
echo "PASS: sched_setaffinity() widen attempt was rejected (rc=$rc)"
