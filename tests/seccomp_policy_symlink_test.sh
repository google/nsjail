#!/bin/sh
# A seccomp policy file must not be opened through a symlink. Besides
# following an attacker-controlled link, parse errors from the target file can
# echo identifiers from an arbitrary root-readable file into the log.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
	echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
	exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-seccomp-symlink.XXXXXX")
cleanup() {
	rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

printf 'DEFAULT ALLOW\n' > "$T/policy"
ln -s "$T/policy" "$T/policy-link"

args="-q -Mo --disable_clone_newuser --disable_clone_newnet --disable_clone_newcgroup --disable_clone_newns --disable_clone_newpid --disable_clone_newipc --disable_clone_newuts --disable_proc"

if ! "$nsjail_bin" $args -P "$T/policy" -- /bin/true >"$T/direct.out" 2>&1; then
	echo "FAIL: regular seccomp policy file was rejected" >&2
	cat "$T/direct.out" >&2
	exit 1
fi

if "$nsjail_bin" $args -P "$T/policy-link" -- /bin/true >"$T/link.out" 2>&1; then
	echo "FAIL: symlinked seccomp policy file was accepted" >&2
	cat "$T/link.out" >&2
	exit 1
fi

if ! grep -q "Refusing to open symlink as seccomp policy file" "$T/link.out"; then
	echo "FAIL: symlinked policy was rejected without the symlink diagnostic" >&2
	cat "$T/link.out" >&2
	exit 1
fi

echo "seccomp_policy_symlink_test: PASS"
exit 0
