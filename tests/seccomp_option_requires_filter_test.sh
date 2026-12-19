#!/bin/sh
# seccomp_log and seccomp_unotify_report are silently ignored unless the
# corresponding seccomp policy or unotify tracing is enabled.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP: requires root"
    exit 77
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-seccomp-option.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

NO_NS="--disable_clone_newuser --disable_clone_newns --disable_clone_newpid --disable_clone_newipc --disable_clone_newuts --disable_clone_newcgroup --disable_clone_newnet --disable_proc"

# Control: the jail runs, and seccomp_log is accepted when a policy exists.
"$nsjail_bin" -q -Mo $NO_NS -- /bin/true
"$nsjail_bin" -q -Mo $NO_NS --seccomp_log --seccomp_string 'DEFAULT ALLOW' -- /bin/true

expect_rejected() {
    name="$1"
    expected="$2"
    shift 2
    log="$T/$name.log"
    if "$nsjail_bin" "$@" >"$log" 2>&1; then
        echo "FAIL: $name was silently accepted" >&2
        cat "$log" >&2
        exit 1
    fi
    if ! grep -Fq "$expected" "$log"; then
        echo "FAIL: $name did not report the expected diagnostic" >&2
        cat "$log" >&2
        exit 1
    fi
}

expect_rejected cli_report "requires --seccomp_unotify" \
    -q -Mo $NO_NS --seccomp_unotify_report "$T/report" -- /bin/true
expect_rejected cli_log "seccomp_log requires a seccomp policy" \
    -q -Mo $NO_NS --seccomp_log -- /bin/true

cat > "$T/report.cfg" <<'CFG'
mode: ONCE
clone_newnet: false
clone_newuser: false
clone_newns: false
clone_newpid: false
clone_newipc: false
clone_newuts: false
clone_newcgroup: false
seccomp_unotify_report: "/tmp/nsjail-unotify-report-unused"
CFG

cat > "$T/log.cfg" <<'CFG'
mode: ONCE
clone_newnet: false
clone_newuser: false
clone_newns: false
clone_newpid: false
clone_newipc: false
clone_newuts: false
clone_newcgroup: false
seccomp_log: true
CFG

expect_rejected cfg_report "requires --seccomp_unotify" \
    -q -Mo --config "$T/report.cfg" -- /bin/true
expect_rejected cfg_log "seccomp_log requires a seccomp policy" \
    -q -Mo --config "$T/log.cfg" -- /bin/true

echo "seccomp_option_requires_filter_test: PASS"
