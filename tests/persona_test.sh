#!/bin/bash
#
# The personality is inherited across clone() and execve(). Verify that the flags managed with the
# persona_* options don't leak from the launcher into the jail, unless they were requested.

set -u

NSJAIL="${1:-./nsjail}"
FAILED=0

# check <description> <expected personality> <setarch args...> -- <nsjail args...>
check() {
	local desc="$1" expected="$2"
	shift 2
	local launcher=()
	while [ "$1" != "--" ]; do
		launcher+=("$1")
		shift
	done
	shift
	local got
	got="$("${launcher[@]}" "$NSJAIL" -q --chroot / --user 99999 --group 99999 \
		"${EXTRA[@]}" "$@" \
		-- /bin/cat /proc/self/personality 2>/dev/null)"
	if [ "$got" = "$expected" ]; then
		echo "PASS: $desc"
	else
		echo "FAIL: $desc: expected personality '$expected', got '$got'"
		FAILED=1
	fi
}

if ! setarch "$(uname -m)" -R /bin/true 2>/dev/null; then
	echo "SKIP: setarch -R is not available"
	exit 0
fi

ARCH="$(uname -m)"
for mode in -Mo -Me; do
	EXTRA=()
	if [ "$mode" = "-Me" ]; then
		# Same restrictions as in the other -Me tests: the process sets itself up here
		EXTRA=(--disable_clone_newuser --disable_clone_newnet --disable_clone_newcgroup
			--disable_clone_newns --disable_clone_newpid --disable_clone_newipc
			--disable_clone_newuts --disable_proc)
		if [ "$(id -u)" -ne 0 ]; then
			echo "SKIP: $mode: needs root"
			continue
		fi
	fi
	check "$mode: clean launcher" 00000000 env -- "$mode"
	check "$mode: inherited ADDR_NO_RANDOMIZE is cleared" 00000000 \
		setarch "$ARCH" -R -- "$mode"
	check "$mode: inherited MMAP_PAGE_ZERO is cleared" 00000000 \
		setarch "$ARCH" -Z -- "$mode"
	check "$mode: requested ADDR_NO_RANDOMIZE is applied" 00040000 \
		env -- "$mode" --persona_addr_no_randomize
	check "$mode: only the requested flag is kept" 00040000 \
		setarch "$ARCH" -R -Z -- "$mode" --persona_addr_no_randomize
	# WHOLE_SECONDS has no persona_* option, so it's not changed
	check "$mode: unmanaged flags are preserved" 02000000 \
		setarch "$ARCH" -R -S -- "$mode"
done

exit $FAILED
