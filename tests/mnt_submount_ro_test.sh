#!/bin/sh
# Submounts which are read-only on the host must stay read-only below a writable
# bind (-B), also when mount_setattr(2) is unavailable and the legacy backend has
# to re-flag cloned submounts one by one.
set -eu

nsjail_bin=$(realpath "${1:-./nsjail}")
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

# Without root the test needs a user namespace, where the kernel locks the
# read-only flag of cloned mounts and hides the problem.
if [ "${2:-}" != "--in-mntns" ]; then
    if [ "$(id -u)" -ne 0 ] || ! command -v strace >/dev/null ||
        ! unshare -m --propagation private true 2>/dev/null; then
        exit 77
    fi
    exec unshare -m --propagation private "$0" "$nsjail_bin" --in-mntns
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-submount-ro.XXXXXXXX")
cleanup() {
    umount -l "$T" 2>/dev/null || :
    rmdir "$T"
}
trap cleanup EXIT
mount -t tmpfs none "$T" || exit 77

# rw/: writable, with one read-only and one writable submount.
# parent/: bound read-only, with rw/ bound beneath it.
mkdir -p "$T/rw/ro_sub" "$T/rw/rw_sub" "$T/parent/child" "$T/parent/sub"
for d in rw/ro_sub rw/rw_sub parent/sub; do
    mount -t tmpfs none "$T/$d"
done
mount -o remount,bind,ro "$T/rw/ro_sub"

# check <label> <expected> <nsjail args...>
check() {
    label=$1
    expected=$2
    shift 2
    got=$("$@" -- /bin/sh -c '
        for d in /tmp/d /tmp/d/sub /tmp/d/ro_sub /tmp/d/rw_sub \
            /tmp/d/child /tmp/d/child/ro_sub /tmp/d/child/rw_sub; do
            [ -d "$d" ] || continue
            if touch "$d/probe" 2>/dev/null; then echo "$d:rw"; else echo "$d:ro"; fi
        done' | tr '\n' ' ')
    if [ "$got" != "$expected" ]; then
        echo "FAIL($label): expected '$expected', got '$got'" >&2
        exit 1
    fi
    echo "PASS: mnt_submount_ro_test ($label)"
}

jail="$nsjail_bin --experimental_mnt=old -q -Mo --user 0 --group 0 --disable_clone_newuser
    --disable_clone_newnet --disable_clone_newcgroup --disable_proc --chroot / -T /tmp"
no_setattr="strace -f -qq -o /dev/null -e trace=mount_setattr -e inject=mount_setattr:error=ENOSYS"
if ! strace -qq -o /dev/null -e trace=mount_setattr -e inject=mount_setattr:error=ENOSYS \
    true 2>/dev/null; then
    exit 77
fi

rw_expected="/tmp/d:rw /tmp/d/ro_sub:ro /tmp/d/rw_sub:rw "
nested_expected="/tmp/d:ro /tmp/d/sub:ro /tmp/d/child:rw /tmp/d/child/ro_sub:ro /tmp/d/child/rw_sub:rw "

# shellcheck disable=SC2086
{
    check "writable bind" "$rw_expected" $jail -B "$T/rw:/tmp/d"
    check "writable bind, no mount_setattr" "$rw_expected" $no_setattr $jail -B "$T/rw:/tmp/d"
    check "writable below read-only bind" "$nested_expected" \
        $jail -R "$T/parent:/tmp/d" -B "$T/rw:/tmp/d/child"
    check "writable below read-only bind, no mount_setattr" "$nested_expected" \
        $no_setattr $jail -R "$T/parent:/tmp/d" -B "$T/rw:/tmp/d/child"
}
