#!/bin/sh
#
# The no-userns fast path in initNsFromChild() may only keep the current
# credentials when the real, effective, and saved IDs all match the requested
# jail IDs. Run a copy of nsjail with a setgid bit so the effective/saved GID
# differs from the requested primary GID; the binary must fail closed instead
# of launching the jail with the elevated group ID.
#
set -u

nsjail=${1:-./nsjail}
primary_gid=$(id -g)
is_root=0
if [ "$(id -u)" -eq 0 ]; then
	is_root=1
fi

group_to_set=""
if [ "$is_root" -eq 1 ]; then
	group_to_set=1234
else
	for g in $(id -G); do
		if [ "$g" != "$primary_gid" ]; then
			group_to_set=$g
			break
		fi
	done
	if [ -z "$group_to_set" ]; then
		echo "SKIP: no secondary group available for setgid test"
		exit 0
	fi
fi

tmpdir=$(mktemp -d "$(pwd)/nsjail-effective-ids.XXXXXX") || exit 2
trap 'rm -rf "$tmpdir"' EXIT INT TERM
if [ "$is_root" -eq 1 ]; then
	chmod 755 "$tmpdir" || exit 2
fi

bin="$tmpdir/nsjail"
cp "$nsjail" "$bin" || exit 2
chgrp "$group_to_set" "$bin" || exit 2
chmod 2755 "$bin" || exit 2

run_nsjail() {
	if [ "$is_root" -eq 1 ]; then
		setpriv --reuid 1000 --regid 1000 --clear-groups -- "$bin" "$@"
	else
		"$bin" "$@"
	fi
}

set +e
run_nsjail -q -Mo \
	--disable_clone_newuser --disable_clone_newnet --disable_clone_newcgroup \
	--disable_clone_newns --disable_clone_newpid --disable_clone_newipc \
	--disable_clone_newuts --disable_proc -- /bin/true >"$tmpdir/out" 2>&1
rc=$?

if [ "$rc" -eq 0 ]; then
	echo "FAIL: nsjail launched with elevated effective/saved GID (rc=0)"
	cat "$tmpdir/out"
	exit 1
fi
if [ "$rc" -ne 255 ]; then
	echo "FAIL: nsjail returned unexpected exit code $rc (expected 255)"
	cat "$tmpdir/out"
	exit 1
fi

echo "no_userns_effective_ids_test: PASS"
exit 0
