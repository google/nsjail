#!/bin/sh
# Regression test: with cgroup v2 limits and a cgroup namespace, the jail's cgroup namespace
# must be rooted at its own NSJAIL.<pid> cgroup, i.e. /proc/self/cgroup reads "0::/".
# If the namespace is created before the child is moved into its cgroup, the jail instead sees
# a path outside its namespace root, e.g. "0::/../../NSJAIL.<pid>".
#
# Needs root and a writable cgroup v2 hierarchy at /sys/fs/cgroup (e.g. a container started
# with --cgroupns=host). Exit 77 means the test was skipped.
set -u

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP: cgroupns test needs root" >&2
    exit 77
fi
if [ "$(stat -f -c %T /sys/fs/cgroup 2>/dev/null)" != "cgroup2fs" ]; then
    echo "SKIP: /sys/fs/cgroup is not a cgroup v2 hierarchy" >&2
    exit 77
fi

limits="--use_cgroupv2 --cgroupv2_mount /sys/fs/cgroup --cgroup_pids_max 64 --cgroup_mem_max 268435456"
base="-q --chroot / --disable_clone_newnet"

# Probe: can this environment set up cgroup v2 limits at all?
if ! "$nsjail_bin" -Mo $base $limits --user 99999 --group 99999 -- /bin/true >/dev/null 2>&1; then
    echo "SKIP: cannot set up cgroup v2 limits here" >&2
    exit 77
fi

fail=0
check() {
    desc=$1
    shift
    got=$("$nsjail_bin" "$@" -- /bin/cat /proc/self/cgroup 2>/dev/null)
    if [ "$got" = "0::/" ]; then
        echo "PASS: $desc"
    else
        echo "FAIL: $desc: /proc/self/cgroup is '$got', expected '0::/'" >&2
        fail=1
    fi
}

check "cgroupns rooted at the jail cgroup (user namespace)" \
    -Mo $base $limits --user 99999 --group 99999
check "cgroupns rooted at the jail cgroup (no user namespace)" \
    -Mo $base $limits --disable_clone_newuser --user 99999 --group 99999
check "cgroupns rooted at the jail cgroup (execve mode)" \
    -Me $base $limits --disable_clone_newuser --disable_clone_newpid --user 99999 --group 99999

exit $fail
