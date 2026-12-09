#!/bin/sh
# Regression test: traffic_rule entries must be evaluated in config order, for both
# IPv4 and IPv6. A narrower ALLOW listed before a broader DROP must come first in the
# jail's policy routing rules.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi
if ! command -v ip > /dev/null 2>&1; then
    echo "FAIL: ip(8) not found" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-traffic-rule-order.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

cat > "$T/order.cfg" <<EOT
mode: ONCE
skip_setsid: true
mount { src: "/" dst: "/" is_bind: true }
traffic_rule { dst_ip: "10.1.0.0/16" action: ALLOW }
traffic_rule { dst_ip: "10.0.0.0/8" action: DROP }
traffic_rule { ip_family: IPV6 dst_ip: "fd00:1::/32" action: ALLOW }
traffic_rule { ip_family: IPV6 dst_ip: "fd00::/8" action: DROP }
EOT

# Line number of the first line of an "ip rule" listing containing $2.
check_before() {
    family=$1
    first=$2
    second=$3
    rules=$("$nsjail_bin" -q --user 99999 --group 99999 --config "$T/order.cfg" -- \
        /bin/sh -c "ip $family rule show") || {
        echo "FAIL: nsjail failed to start" >&2
        exit 1
    }
    a=$(printf '%s\n' "$rules" | grep -n -F "to $first " | head -n1 | cut -d: -f1)
    b=$(printf '%s\n' "$rules" | grep -n -F "to $second " | head -n1 | cut -d: -f1)
    if [ -z "$a" ] || [ -z "$b" ]; then
        echo "FAIL: missing rule for $first or $second:" >&2
        printf '%s\n' "$rules" >&2
        exit 1
    fi
    if [ "$a" -ge "$b" ]; then
        echo "FAIL: $first is evaluated after $second:" >&2
        printf '%s\n' "$rules" >&2
        exit 1
    fi
}

check_before -4 10.1.0.0/16 10.0.0.0/8
check_before -6 fd00:1::/32 fd00::/8

echo "PASS: traffic_rule_order_test"
