#!/bin/sh
# Regression test for process-inspection coverage in the shipped seccomp
# denylist configs.
#
# Part 1 needs no privileges: every shipped denylist config must block the
# syscalls that reach the same primitive as ptrace and process_vm_*, namely
# process_madvise, process_mrelease, pidfd_getfd and kcmp, in a KILL_PROCESS
# block.
#
# Part 2 needs root and a built nsjail: the policy is taken verbatim from
# configs/apache.cfg, applied to a live jail, and none of those syscalls may
# return. It prints SKIP and exits 77 when the host cannot run it.
set -eu

nsjail_bin=${1:-./nsjail}
guest_bin=${2:-./tests/seccomp_process_inspection_guest}

# nsjail runs the guest with the jail root as its working directory, so both
# paths must be absolute or the exec fails inside the sandbox.
nsjail_bin=$(realpath "$nsjail_bin" 2>/dev/null || echo "$nsjail_bin")
guest_bin=$(realpath "$guest_bin" 2>/dev/null || echo "$guest_bin")

required="ptrace process_vm_readv process_vm_writev process_madvise process_mrelease pidfd_getfd kcmp"

if [ ! -x "$guest_bin" ]; then
    echo "FAIL: guest helper not found at '$guest_bin' (run make first)" >&2
    exit 1
fi

# --- Part 1: the shipped denylist configs ---

failed=0
checked=0
for cfg in configs/*.cfg; do
    # Skip the allowlist example and any config that carries no seccomp policy.
    grep -q 'seccomp_string' "$cfg" || continue
    grep -q 'DEFAULT ALLOW' "$cfg" || continue

    block=$(sed -n '/KILL_PROCESS {/,/}/p' "$cfg")
    missing=""
    for sc in $required; do
        printf '%s\n' "$block" | grep -q "$sc" || missing="$missing $sc"
    done
    if [ -n "$missing" ]; then
        echo "FAIL: $cfg does not block:$missing" >&2
        failed=1
    fi
    checked=$((checked + 1))
done

# The JSON variant mirrors bash-with-fake-geteuid.cfg and has no .cfg extension.
json=configs/bash-with-fake-geteuid.json
if [ -f "$json" ]; then
    missing=""
    for sc in $required; do
        grep -q "\"$sc" "$json" || missing="$missing $sc"
    done
    if [ -n "$missing" ]; then
        echo "FAIL: $json does not block:$missing" >&2
        failed=1
    fi
    checked=$((checked + 1))
fi

if [ "$checked" -eq 0 ]; then
    echo "FAIL: no denylist configs found under configs/" >&2
    exit 1
fi

if [ "$failed" -ne 0 ]; then
    exit 1
fi
echo "PASS: $checked shipped denylist configs block the process inspection set"

# --- Part 2: the policy actually stops the syscalls ---

if [ "$(uname -s)" != Linux ]; then
    echo "SKIP: requires Linux"
    exit 77
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP: requires root to build the jail"
    exit 77
fi
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-seccomp-proc.XXXXXXXX")
# The jail drops capabilities, so a path under a 0750 home directory is not
# traversable from inside it. Run a copy from the world-readable temp dir.
guest_in_jail="$T/guest"
cp "$guest_bin" "$guest_in_jail"
chmod 0755 "$guest_in_jail"
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

policy=$(sed -n '/KILL_PROCESS {/,/}/p' configs/apache.cfg)

{
    echo 'mode: ONCE'
    echo 'hostname: "SECCOMP-PROC"'
    echo 'time_limit: 60'
    echo 'mount {'
    echo '	src: "/"'
    echo '	dst: "/"'
    echo '	is_bind: true'
    echo '	rw: false'
    echo '}'
    printf '%s\n' "$policy"
    echo 'seccomp_string: "DEFAULT ALLOW"'
} > "$T/test.cfg"

# Control: the jail starts and the guest runs, so a missing SURVIVED line below
# means the policy acted, not that the jail failed to come up.
control=$("$nsjail_bin" -q -Mo -C "$T/test.cfg" -- "$guest_in_jail" ok 2>&1 || true)
printf '%s\n' "$control" | grep -q 'JAIL OK' || {
    echo "FAIL: the jail did not start the guest:" >&2
    printf '%s\n' "$control" | tail -5 >&2
    exit 1
}

for sc in process_madvise process_mrelease pidfd_getfd kcmp; do
    out=$("$nsjail_bin" -q -Mo -C "$T/test.cfg" -- "$guest_in_jail" "$sc" 2>&1 || true)
    if printf '%s\n' "$out" | grep -q "SURVIVED $sc"; then
        echo "FAIL: $sc returned inside the jail" >&2
        exit 1
    fi
    if printf '%s\n' "$out" | grep -q "UNAVAILABLE $sc"; then
        echo "SKIP: $sc is not defined for this architecture"
        continue
    fi
    echo "PASS: $sc is stopped by the policy"
done

echo "PASS: seccomp_process_inspection_test"
