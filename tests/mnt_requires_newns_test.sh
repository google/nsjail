#!/bin/sh
# Mounts cannot be set up without CLONE_NEWNS. Verify that nsjail rejects them
# instead of running the command with the mounts silently missing.
set -eu

nsjail_bin=${1:-./nsjail}

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-mnt-newns.XXXXXXXX")
trap 'rm -rf "$T"' EXIT HUP INT TERM
mkdir "$T/dir"

NO_NS="--disable_clone_newns --disable_clone_newuser --disable_clone_newnet --disable_clone_newpid --disable_clone_newipc --disable_clone_newuts --disable_clone_newcgroup"

expect_accepted() {
	name="$1"
	shift
	if ! "$nsjail_bin" -q "$@" -- /bin/true >"$T/log" 2>&1; then
		echo "FAIL: $name was rejected" >&2
		cat "$T/log" >&2
		exit 1
	fi
}

expect_rejected() {
	name="$1"
	shift
	if "$nsjail_bin" -q "$@" -- /bin/true >"$T/log" 2>&1; then
		echo "FAIL: $name was silently ignored" >&2
		exit 1
	fi
	if ! grep -Fq "requires CLONE_NEWNS" "$T/log"; then
		echo "FAIL: $name did not report the expected error" >&2
		cat "$T/log" >&2
		exit 1
	fi
}

for mode in -Mo -Me; do
	expect_rejected "$mode --bindmount_ro" $mode $NO_NS -R "$T/dir"
	expect_rejected "$mode --bindmount" $mode $NO_NS -B "$T/dir"
	expect_rejected "$mode --tmpfsmount" $mode $NO_NS -T "$T/dir"
	expect_rejected "$mode --mount" $mode $NO_NS -m "none:$T/dir:tmpfs"
	expect_rejected "$mode --symlink" $mode $NO_NS -s "/dev/null:$T/dir/link"
done

cat >"$T/root.cfg" <<EOF
mode: ONCE
mount { src: "$T/dir" dst: "/" is_bind: true }
EOF
expect_rejected "root mount from config" --config "$T/root.cfg" $NO_NS

if [ "$(id -u)" -ne 0 ]; then
	echo "mnt_requires_newns_test: PASS (cases which run a command require root)"
	exit 0
fi

# Neither --chroot nor the /proc entry added by default is rejected.
expect_accepted "no mounts" -Mo $NO_NS
expect_accepted "--chroot" -Mo $NO_NS --chroot /
if ! grep -Fq "will not be read-only" "$T/log"; then
	echo "FAIL: no warning about writable --chroot" >&2
	exit 1
fi

cat >"$T/optional.cfg" <<EOF
mode: ONCE
mount { src: "$T/dir" dst: "$T/dir" is_bind: true mandatory: false }
EOF
expect_accepted "optional mount from config" --config "$T/optional.cfg" $NO_NS

echo "mnt_requires_newns_test: PASS"
