#!/bin/sh
# macvlan companion options require macvlan_iface, and invalid macvlan modes
# must be rejected for config files as well as command-line arguments.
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

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-macvlan-config.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

NO_NS="--disable_clone_newuser --disable_clone_newns --disable_clone_newpid --disable_clone_newipc --disable_clone_newuts --disable_clone_newcgroup --disable_clone_newnet --disable_proc"

expect_rejected() {
    name="$1"
    expected="$2"
    shift 2
    log="$T/$name.log"
    if "$nsjail_bin" -q "$@" >"$log" 2>&1; then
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

# Control: disabled namespaces still allow a simple jail to run.
"$nsjail_bin" -q -Mo $NO_NS -- /bin/true

cat > "$T/vs_without_iface.cfg" <<'CFG'
mode: ONCE
macvlan_vs_ip: "192.0.2.1"
CFG
expect_rejected vs_without_iface "macvlan_vs_* options require macvlan_iface" \
    --config "$T/vs_without_iface.cfg" $NO_NS -- /bin/true

cat > "$T/bad_mode.cfg" <<'CFG'
mode: ONCE
macvlan_iface: "lo"
macvlan_vs_mo: "not-a-mode"
CFG
expect_rejected bad_mode "Invalid macvlan_vs_mo mode" \
    --config "$T/bad_mode.cfg" $NO_NS -- /bin/true

expect_rejected cli_vs_without_iface "macvlan_vs_* options require macvlan_iface" \
    --macvlan_vs_ma "00:11:22:33:44:55" $NO_NS -- /bin/true

echo "macvlan_config_validation_test: PASS"
