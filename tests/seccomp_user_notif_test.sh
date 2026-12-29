#!/bin/sh
# Regression test for the seccomp USER_NOTIF guard in the shipped denylist
# configs. A jailed process that can install a SECCOMP_RET_USER_NOTIF filter
# can intercept another process's syscalls and read/write its memory, which is
# the same capability the shipped configs block ptrace for. The configs must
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
grep '^seccomp_string:' "$policy_cfg" > "$T/policy.lines" || fail "no seccomp_string lines in $policy_cfg"

write_cfg() {
    # $1 = destination, $2 = "guarded" or "unguarded"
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
        echo 'disable_no_new_privs: false'
        echo "mount { src: \"$T\" dst: \"/probe\" is_bind: true rw: false }"
        echo 'exec_bin {'
        echo '    path: "/probe/probe"'
        echo '}'
        while IFS= read -r line; do
            case "$2" in
                unguarded)
                    case "$line" in
                        *SECCOMP_FILTER_FLAG_NEW_LISTENER*|*'KILL_PROCESS {'*|*'seccomp {'*) continue ;;
                    esac
                    ;;
            esac
            echo "$line"
        done < "$T/policy.lines"
    } > "$1"
}

write_cfg "$T/guarded.cfg" guarded
write_cfg "$T/unguarded.cfg" unguarded

run_case() {
    # $1 = config, remaining args = expected substrings
    cfg=$1
    shift
    out="$T/out.$(basename "$cfg").txt"
    set +e
    "$nsjail_bin" -q -C "$cfg" > "$out" 2>"$out.err"
    rc=$?
    set -e
    printf '%s' "$rc" > "$T/rc"
}

# 2. Baseline: without the guard the listener install succeeds. If this case
#    does not reproduce, the kernel or the probe changed and the test below
#    would pass for the wrong reason.
run_case "$T/unguarded.cfg"
rc=$(cat "$T/rc")
grep -q 'new_listener_rc=' "$T/out.unguarded.cfg.txt" \
    || { cat "$T/out.unguarded.cfg.txt" "$T/out.unguarded.cfg.txt.err" >&2; fail "baseline: listener install did not succeed without the guard (rc=$rc)"; }
echo "ok: baseline - listener install succeeds without the guard"

# 3. With the guard, the process must die at the listener install, and it must
#    still have got through the plain filter install first.
run_case "$T/guarded.cfg"
rc=$(cat "$T/rc")
grep -q 'plain_install_rc=0' "$T/out.guarded.cfg.txt" \
    || { cat "$T/out.guarded.cfg.txt" "$T/out.guarded.cfg.txt.err" >&2; fail "guarded: plain filter install was blocked (rc=$rc)"; }
if grep -q 'new_listener_rc=' "$T/out.guarded.cfg.txt"; then
    cat "$T/out.guarded.cfg.txt" "$T/out.guarded.cfg.txt.err" >&2
    fail "guarded: listener install was allowed (rc=$rc)"
fi
grep -q 'step=new_listener' "$T/out.guarded.cfg.txt" \
    || { cat "$T/out.guarded.cfg.txt" "$T/out.guarded.cfg.txt.err" >&2; fail "guarded: probe never reached the listener step (rc=$rc)"; }
echo "ok: guarded - listener install is killed, plain filter install still works"

echo "PASS: seccomp USER_NOTIF guard"
