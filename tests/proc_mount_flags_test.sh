#!/bin/sh
# Explicitly configured procfs mounts must carry the same nosuid,nodev,noexec
# restrictions as nsjail's auto-provisioned /proc mount.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
	echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
	exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-proc-mount-flags.XXXXXX")
cleanup() {
	rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

good_cfg="$T/proc.cfg"
cat > "$good_cfg" <<'EOF'
mode: ONCE
mount { src: "nsjail-proc" dst: "/proc" fstype: "proc" rw: false }
EOF

bad_cfg="$T/proc-relax.cfg"
cat > "$bad_cfg" <<'EOF'
mode: ONCE
mount { src: "nsjail-proc" dst: "/proc" fstype: "proc" rw: false options: "suid" }
EOF

modes="old"
if "$nsjail_bin" --experimental_mnt=new -q -Mo --chroot / --disable_proc -- /bin/true \
    >/dev/null 2>&1; then
	modes="old new"
fi

for mode in $modes; do
	out=$("$nsjail_bin" --experimental_mnt="$mode" -q --config "$good_cfg" --chroot / -- \
		/bin/sh -c "grep ' /proc ' /proc/self/mountinfo" 2>&1)
	line=$(printf '%s\n' "$out" | grep -- '- proc nsjail-proc ' | tail -n 1 || true)
	if [ -z "$line" ]; then
		echo "FAIL($mode): explicit procfs mount not found in mountinfo" >&2
		printf '%s\n' "$out" >&2
		exit 1
	fi
	for flag in ro nosuid nodev noexec; do
		if ! printf '%s\n' "$line" | grep -q "$flag"; then
			echo "FAIL($mode): explicit procfs mount lacks $flag: $line" >&2
			exit 1
		fi
	done

	if "$nsjail_bin" --experimental_mnt="$mode" -q --config "$bad_cfg" --chroot / -- \
		/bin/true >"$T/relax.out" 2>&1; then
		echo "FAIL($mode): explicit procfs mount accepted relaxing 'suid' option" >&2
		exit 1
	fi
done

echo "proc_mount_flags_test: PASS"
exit 0
