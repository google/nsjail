#!/bin/sh
# Regression test: two jails with the same HOST_TO_GUEST UDP redirect must
# not both bind the tuple. The second jail must fail at bind with EADDRINUSE,
# and the first jail must keep receiving its datagrams.
set -eu

# --user_net configures addresses inside a new network namespace, which needs
# CAP_NET_ADMIN there. Without it this test cannot run, so skip instead of
# failing: exit 77 is the capability-skip contract used by the other
# integration tests (see tests/newapi_recursive_readonly.sh).
if [ "$(uname -s)" != Linux ]; then
    echo "SKIP: requires Linux"
    exit 77
fi
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP: requires root/CAP_NET_ADMIN for --user_net"
    exit 77
fi
if ! unshare --net true 2>/dev/null; then
    echo "SKIP: requires a usable network namespace"
    exit 77
fi

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi
guest_bin="./tests/nstun_udp_redirect_guest"
if [ ! -x "$guest_bin" ]; then
    echo "FAIL: guest server not found at '$guest_bin' (run make first)" >&2
    exit 1
fi

PA=
PB=
T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-udp-redirect-conflict.XXXXXXXX")
cleanup() {
    kill $PA $PB 2>/dev/null || :
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

# Bind a throwaway UDP socket to let the kernel pick a free port, matching the
# python3 fixture style used by the other nstun tests.
PORT=$(python3 - <<'PY'
import socket

s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", 0))
print(s.getsockname()[1])
s.close()
PY
)
cp "$guest_bin" "$T/guest"
cat > "$T/test.cfg" <<EOF
mode: ONCE
hostname: "UDP-REDIRECT-TEST"
clone_newnet: true
user_net {
  ip4: "10.255.255.2"
  gw4: "10.255.255.1"
  rule4 {
    direction: HOST_TO_GUEST
    action: REDIRECT
    proto: UDP
    dport: $PORT
    redirect_ip: "10.255.255.2"
    redirect_port: $PORT
  }
}
EOF

# First jail: must start and listen.
"$nsjail_bin" -Mo --user_net -C "$T/test.cfg" -B "$T" -- \
    "$T/guest" "$PORT" JAIL-A > "$T/A.log" 2>&1 &
PA=$!
for _ in $(seq 1 50); do
    grep -q "LISTENING" "$T/A.log" 2>/dev/null && break
    sleep 0.2
done
grep -q "LISTENING" "$T/A.log" || {
    echo "FAIL: first jail did not start:" >&2
    tail -5 "$T/A.log" >&2
    exit 1
}

# Second jail, same redirect: must fail at bind.
"$nsjail_bin" -Mo --user_net -C "$T/test.cfg" -B "$T" -- \
    "$T/guest" "$PORT" JAIL-B > "$T/B.log" 2>&1 &
PB=$!
sleep 3
if grep -q "LISTENING" "$T/B.log"; then
    echo "FAIL: second jail bound the same UDP tuple" >&2
    exit 1
fi
grep -q "bind() for HOST_TO_GUEST on port $PORT" "$T/B.log" || {
    echo "FAIL: second jail failed without a bind diagnostic:" >&2
    tail -5 "$T/B.log" >&2
    exit 1
}

# The first jail must still receive its traffic.
python3 -c "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'CONFLICT-TEST', ('127.0.0.1', $PORT))"
sleep 2
[ "$(grep -c GOT "$T/A.log")" -eq 1 ] || {
    echo "FAIL: first jail did not receive its datagram:" >&2
    tail -5 "$T/A.log" >&2
    exit 1
}
[ "$(grep -c GOT "$T/B.log" || true)" -eq 0 ] || {
    echo "FAIL: second jail received a datagram" >&2
    exit 1
}

echo "PASS: nstun_udp_redirect_conflict_test"
