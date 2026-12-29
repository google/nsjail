#!/bin/bash
# With the PASTA backend a jail must not reach services which listen on the
# host's loopback only, unless map_gw is explicitly enabled.

set -u

NSJAIL="$(realpath "${1:-./nsjail}")"
GW="10.255.255.1"

TMPDIR="$(mktemp -d)"
SERVER_PID=""
cleanup() {
	[ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
	rm -rf "$TMPDIR"
}
trap cleanup EXIT

# Answers every connection with "host-loopback" on a free port of 127.0.0.1
python3 - "$TMPDIR/port" <<'EOF' &
import os, socket, sys
s = socket.create_server(("127.0.0.1", 0))
with open(sys.argv[1] + ".tmp", "w") as f:
    f.write(str(s.getsockname()[1]))
os.rename(sys.argv[1] + ".tmp", sys.argv[1])
while True:
    c, _ = s.accept()
    c.sendall(b"host-loopback\n")
    c.close()
EOF
SERVER_PID=$!

for _ in $(seq 50); do
	[ -s "$TMPDIR/port" ] && break
	sleep 0.1
done
PORT="$(cat "$TMPDIR/port")" || exit 1

# $1: additional options of the 'pasta' message
# Prints "no-network" if pasta did not configure the jail's network at all, so
# that a broken setup is not mistaken for a blocked connection.
run_jail() {
	cat > "$TMPDIR/jail.cfg" <<EOF
mode: ONCE
mount_proc: true
mount { src: "/" dst: "/" is_bind: true }
user_net {
	backend: PASTA
	ip6: ""
	gw6: ""
	pasta { ip6_enabled: false $1 }
}
EOF
	"$NSJAIL" --config "$TMPDIR/jail.cfg" -q -t 10 -- /bin/bash -c "
		for _ in \$(seq 30); do
			grep -q '00000000.01FFFF0A' /proc/net/route && break
			sleep 0.1
		done
		grep -q '00000000.01FFFF0A' /proc/net/route || { echo no-network; exit; }
		timeout 3 /bin/bash -c 'cat < /dev/tcp/$GW/$PORT' || echo blocked
	" 2>/dev/null
}

check() {
	local out
	out="$(run_jail "$2")"
	if [ "$out" != "$3" ]; then
		echo "FAIL: $1: got '$out', expected '$3'"
		exit 1
	fi
	echo "PASS: $1: $out"
}

check "map_gw not set" "" "blocked"
check "map_gw: false" "map_gw: false" "blocked"
check "map_gw: true" "map_gw: true" "host-loopback"
