#!/bin/sh
# Regression test: predictable staging work directories must not be
# pre-plantable by a local attacker.
#
# findWorkDir() falls through to /tmp/nsjail.<uid>.root (and .tmp for
# src_content staging) when /run/user is unavailable.  Previously a
# pre-planted symlink there was followed by the staging mount tree, and an
# attacker-owned/world-writable directory was accepted (and could be renamed
# and swapped for a symlink mid-staging).  nsjail must refuse both and fall
# through to the next candidate instead.
#
# The /run/user candidates are neutralised by bind-mounting a read-only
# tmpfs over /run/user inside a private mount namespace; without unshare(1)
# or mount privileges this test skips (exit 77).
set -eu

nsjail_bin=${1:-./nsjail}
case "$nsjail_bin" in
    /*) ;;
    *) nsjail_bin=$(pwd)/$nsjail_bin ;;
esac
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi
if ! command -v unshare >/dev/null 2>&1; then
    echo "SKIP: unshare(1) not available"
    exit 77
fi

uid=$(id -u)
T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-mnt-workdir.XXXXXXXX")
root_link=/tmp/nsjail.$uid.root
tmp_link=/tmp/nsjail.$uid.tmp
shm_root=/dev/shm/nsjail.$uid.root
shm_tmp=/dev/shm/nsjail.$uid.tmp

# Move any pre-existing staging dirs aside and restore them afterwards.
saved=""
for p in "$root_link" "$tmp_link" "$shm_root" "$shm_tmp"; do
    if [ -e "$p" ] || [ -L "$p" ]; then
        mv "$p" "$p.workdir-test-saved.$$" || {
            echo "SKIP: cannot move aside pre-existing $p"
            exit 77
        }
        saved="$saved $p"
    fi
done
cleanup() {
    rm -rf "$root_link" "$tmp_link" "$shm_root" "$shm_tmp"
    for p in $saved; do
        mv "$p.workdir-test-saved.$$" "$p" 2>/dev/null || :
    done
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$T/victim" "$T/victim2"
printf 'victim-marker\n' > "$T/victim/marker"

run_jail() {
    # $1 = mount backend (old/new)
    unshare -m sh -c '
        mount -t tmpfs -o ro,mode=555 tmpfs /run/user || exit 77
        exec "$1" --experimental_mnt="$2" -Mo --disable_proc \
            --user 99999 --group 99999 \
            -R /usr -R /lib -R /lib64 -- /usr/bin/ls /
    ' sh "$nsjail_bin" "$1" 2>&1
}

for mode in old new; do
    # 1. Pre-planted symlinks at both predictable /tmp staging paths.
    rm -rf "$root_link" "$tmp_link" "$shm_root" "$shm_tmp"
    ln -s "$T/victim" "$root_link"
    ln -s "$T/victim2" "$tmp_link"
    out=$(run_jail "$mode") || {
        rc=$?
        if [ "$rc" -eq 77 ]; then
            echo "SKIP: cannot mount tmpfs over /run/user"
            exit 77
        fi
        # The new mount API may be unavailable on older kernels.
        if [ "$mode" = new ]; then
            echo "SKIP: new mount API unavailable: $out"
            continue
        fi
        echo "FAIL($mode): jail failed with planted staging symlinks: $out" >&2
        exit 1
    }
    echo "$out" | grep -q "Refusing to use '$root_link' as a staging directory" || {
        echo "FAIL($mode): staging symlink was not refused: $out" >&2
        exit 1
    }
    if [ "$(cat "$T/victim/marker")" != "victim-marker" ] ||
       [ -e "$T/victim/usr" ] || [ -e "$T/victim2/usr" ]; then
        echo "FAIL($mode): staging tree was built through the symlink" >&2
        exit 1
    fi

    # 2. Pre-planted world-writable (attacker-controlled) staging dirs.
    rm -rf "$root_link" "$tmp_link" "$shm_root" "$shm_tmp"
    mkdir "$root_link" "$tmp_link"
    chmod 0777 "$root_link" "$tmp_link"
    out=$(run_jail "$mode") || {
        echo "FAIL($mode): jail failed with planted staging dirs: $out" >&2
        exit 1
    }
    echo "$out" | grep -q "Refusing to use staging directory '$root_link'" || {
        echo "FAIL($mode): world-writable staging dir was not refused: $out" >&2
        exit 1
    }

    echo "PASS: mnt_workdir_test ($mode)"
done
