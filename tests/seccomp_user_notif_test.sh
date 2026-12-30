#!/bin/sh
# Regression test for the seccomp USER_NOTIF guard in the shipped denylist
# configs. A jailed process that can install a SECCOMP_RET_USER_NOTIF filter
# can intercept another process's syscalls and read and write its memory, which
# is the same capability the shipped configs block ptrace for. The configs must
# therefore reject that specific seccomp() call while still allowing ordinary
# filter installation, which nested sandboxes rely on.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-seccomp-user-notif.XXXXXXXX")
cleanup() {
    chmod -R u+w "$T" 2>/dev/null || :
    rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# 1. Every shipped denylist config must carry the guard. Allowlist configs
#    (imagemagick-convert) do not need it because they do not block ptrace.
missing=""
for cfg in configs/*.cfg; do
    grep -q 'DEFAULT ALLOW' "$cfg" || continue
    grep -q 'SECCOMP_FILTER_FLAG_NEW_LISTENER' "$cfg" || missing="$missing $cfg"
done
if [ -n "$missing" ]; then
    fail "denylist config(s) without the USER_NOTIF guard:$missing"
fi
echo "ok: every denylist config carries the USER_NOTIF guard"

cat > "$T/probe.c" <<'PROBE'
#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
    struct sock_filter allow_all[] = { BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
    struct sock_fprog prog = { .len = 1, .filter = allow_all };

    printf("step=plain_install\n");
    fflush(stdout);
    long plain = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
    printf("plain_install_rc=%ld\n", plain);
    fflush(stdout);

    printf("step=new_listener\n");
    fflush(stdout);
    long notif = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                         SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
    printf("new_listener_rc=%ld errno=%d\n", notif, errno);
    fflush(stdout);
    return 0;
}
PROBE

if ! ${CC:-cc} -static -O1 -o "$T/probe" "$T/probe.c" 2>"$T/cc.log"; then
    echo "SKIP: cannot build the static probe ($(head -1 "$T/cc.log"))"
    exit 77
fi

# The policy under test is the one a shipped config actually ships, not a
# hand-written copy: take the seccomp_string lines out of the bash config.
policy_cfg=configs/bash-with-fake-geteuid.cfg
grep '^seccomp_string:' "$policy_cfg" > "$T/shipped.lines" || fail "no seccomp_string lines in $policy_cfg"

# A minimal config with no namespaces, no chroot and no mounts, so the probe is
# exec'd straight from its host path and the only thing under test is the
# seccomp policy.
write_cfg() {
    # $1 = destination, $2 = policy file holding seccomp_string lines
    {
        echo 'name: "seccomp-user-notif-test"'
        echo 'mode: ONCE'
        echo 'hostname: "test"'
        echo 'cwd: "/"'
        echo 'clone_newnet: false'
        echo 'clone_newuser: false'
        echo 'clone_newns: false'
        echo 'clone_newpid: false'
        echo 'clone_newipc: false'
        echo 'clone_newuts: false'
        echo 'clone_newcgroup: false'
        echo 'disable_no_new_privs: false'
        echo 'exec_bin {'
        echo "    path: \"$T/probe\""
        echo '}'
        cat "$2"
    } > "$1"
}

printf 'seccomp_string: "DEFAULT ALLOW"\n' > "$T/unguarded.lines"
write_cfg "$T/guarded.cfg" "$T/shipped.lines"
write_cfg "$T/unguarded.cfg" "$T/unguarded.lines"

run_case() {
    # $1 = config, $2 = output basename
    set +e
    "$nsjail_bin" -q -C "$1" > "$T/$2.out" 2> "$T/$2.err"
    echo $? > "$T/$2.rc"
    set -e
}

# 2. Baseline: with a policy that carries no guard, the listener install
#    succeeds. If this case does not reproduce, the kernel or the probe changed
#    and the guarded case below would pass for the wrong reason.
run_case "$T/unguarded.cfg" unguarded
if [ ! -s "$T/unguarded.out" ]; then
    # The probe printed nothing, so nsjail never got as far as exec'ing it. On a
    # host that refuses the jail itself (no user namespaces, no seccomp access)
    # this is a capability skip, not a regression.
    err=$(head -1 "$T/unguarded.err" 2>/dev/null || :)
    case "$err" in
        *"Operation not permitted"*|*"Permission denied"*|*clone*|*unshare*)
            echo "SKIP: this host cannot create the jail: $err"
            exit 77 ;;
    esac
fi
if ! grep -q 'new_listener_rc=' "$T/unguarded.out"; then
    cat "$T/unguarded.out" "$T/unguarded.err" >&2
    fail "baseline: the listener install did not succeed without the guard (rc=$(cat "$T/unguarded.rc"))"
fi
echo "ok: baseline - listener install succeeds without the guard"
sed 's/^/  baseline: /' "$T/unguarded.out"

# 3. With the shipped policy, the process must get through the plain filter
#    install and then die at the listener install.
run_case "$T/guarded.cfg" guarded
if ! grep -q 'plain_install_rc=0' "$T/guarded.out"; then
    cat "$T/guarded.out" "$T/guarded.err" >&2
    fail "guarded: the plain filter install was blocked (rc=$(cat "$T/guarded.rc"))"
fi
if grep -q 'new_listener_rc=' "$T/guarded.out"; then
    cat "$T/guarded.out" "$T/guarded.err" >&2
    fail "guarded: the listener install was allowed (rc=$(cat "$T/guarded.rc"))"
fi
if ! grep -q 'step=new_listener' "$T/guarded.out"; then
    cat "$T/guarded.out" "$T/guarded.err" >&2
    fail "guarded: the probe never reached the listener step (rc=$(cat "$T/guarded.rc"))"
fi
echo "ok: guarded - listener install is killed, plain filter install still works"
sed 's/^/  guarded: /' "$T/guarded.out"
echo "  guarded: nsjail exit code $(cat "$T/guarded.rc")"

echo "PASS: seccomp USER_NOTIF guard"
