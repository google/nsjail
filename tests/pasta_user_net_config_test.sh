#!/bin/sh
# Reject invalid PASTA user_net configurations instead of silently skipping
# user-mode networking or losing child startup errors.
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

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-pasta-config.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

ARGS="-q -Mo --chroot / --disable_proc --disable_clone_newuser --disable_clone_newns --disable_clone_newpid --disable_clone_newipc --disable_clone_newuts --disable_clone_newcgroup"

expect_rejected() {
    name="$1"
    expected="$2"
    cfg="$3"
    log="$T/$name.log"
    if "$nsjail_bin" $ARGS --config "$cfg" -- /bin/true >"$log" 2>&1; then
        echo "FAIL: $name was accepted" >&2
        cat "$log" >&2
        exit 1
    fi
    if ! grep -Fq "$expected" "$log"; then
        echo "FAIL: $name did not report the expected diagnostic" >&2
        cat "$log" >&2
        exit 1
    fi
}

cat > "$T/missing_pasta.cfg" <<'CFG'
mode: ONCE
user_net {
    backend: PASTA
}
CFG
expect_rejected missing_pasta \
    "PASTA user_net backend requires a 'pasta' configuration block" \
    "$T/missing_pasta.cfg"

cat > "$T/wrong_backend.cfg" <<'CFG'
mode: ONCE
user_net {
    pasta {
        nat: true
    }
}
CFG
expect_rejected wrong_backend \
    "user_net pasta configuration requires the PASTA backend" \
    "$T/wrong_backend.cfg"

cat > "$T/no_ip_family.cfg" <<'CFG'
mode: ONCE
user_net {
    backend: PASTA
    pasta {
        ip4_enabled: false
        ip6_enabled: false
    }
}
CFG
expect_rejected no_ip_family \
    "PASTA user_net requires IPv4 or IPv6 to be enabled" \
    "$T/no_ip_family.cfg"

# Control: a complete PASTA config is accepted by configuration parsing.
# (Spawning the external/embedded pasta helper itself may still fail if it is
# unavailable in this environment, so only check parsing-level diagnostics.)
cat > "$T/valid_pasta.cfg" <<'CFG'
mode: ONCE
user_net {
    backend: PASTA
    pasta {
        nat: true
    }
}
CFG
if "$nsjail_bin" $ARGS --config "$T/valid_pasta.cfg" -- /bin/true >"$T/valid.log" 2>&1; then
    :
elif grep -Fq "requires a 'pasta' configuration block" "$T/valid.log" ||
    grep -Fq "requires the PASTA backend" "$T/valid.log"; then
    echo "FAIL: valid PASTA config was rejected by validation" >&2
    cat "$T/valid.log" >&2
    exit 1
fi

echo "pasta_user_net_config_test: PASS"
