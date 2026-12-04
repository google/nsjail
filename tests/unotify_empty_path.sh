#!/bin/sh
# Integration regression for how the seccomp_unotify report names a file descriptor that is
# looked at with an empty path and AT_EMPTY_PATH.
# Requires Linux, root and a kernel that allows --seccomp_unotify.
# Run directly or through: make test-unotify-empty-path
set -eu

nsjail_bin=${1:-./nsjail}
helper=${2:-./tests/unotify_empty_path_helper}

if [ "$(uname -s)" != Linux ] || [ "$(id -u)" -ne 0 ]; then
    echo "SKIP: requires Linux and root"
    exit 77
fi

# The jail drops CAP_DAC_OVERRIDE, so keep the helper where any user can read it.
workdir=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-unotify-empty-path.XXXXXXXX")
chmod 755 "$workdir"
trap 'rm -rf "$workdir"' EXIT HUP INT TERM
report=$workdir/report
cp "$helper" "$workdir/helper"

run() {
    "$nsjail_bin" -q -Mo --chroot / --user 0 --group 0 --disable_clone_newuser --disable_clone_newnet \
        --seccomp_unotify --seccomp_unotify_report "$report" -- "$@"
}

if ! run /bin/true; then
    echo "SKIP: --seccomp_unotify is not usable here"
    exit 77
fi

target=$(realpath "$workdir/helper")
run "$target" "$target"

awk -v target="$target" '
    /^fs_access \{/ { in_block = 1; path = ""; text = ""; next }
    in_block && /^  path: / { path = $0; sub(/^  path: "/, "", path); sub(/"$/, "", path) }
    in_block && /^\}/ {
        in_block = 0
        if (path == "") {
            seen_empty = 1
            if (text ~ /exists_in_jail: true/) {
                print "FAIL: an empty path is reported as existing in the jail"; failed = 1
            }
        }
        if (path == target) {
            if (text ~ /name: "newfstatat"/ && text ~ /dirfd=[0-9]+/) seen_fstatat = 1
            if (text ~ /name: "statx"/ && text ~ /dirfd=[0-9]+/) seen_statx = 1
        }
        next
    }
    in_block { text = text "\n" $0 }
    END {
        if (!seen_empty) { print "FAIL: the pipe lost its (empty) path entry"; failed = 1 }
        if (!seen_fstatat) { print "FAIL: newfstatat on a descriptor is not reported as " target; failed = 1 }
        if (!seen_statx) { print "FAIL: statx on a descriptor is not reported as " target; failed = 1 }
        exit failed
    }
' "$report" || { cat "$report" >&2; exit 1; }

echo "PASS"
