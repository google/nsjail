#!/bin/sh
# Explicit zero-count UID/GID mappings must be rejected instead of being
# silently widened to a one-ID mapping (CLI and config file paths).
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
	echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
	exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-mapping-count.XXXXXX")
cleanup() {
	rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

expect_reject() {
	if "$nsjail_bin" -q "$@" --help >"$T/out" 2>&1; then
		echo "FAIL: zero-count mapping was accepted: $*" >&2
		cat "$T/out" >&2
		exit 1
	fi
}

expect_accept() {
	if ! "$nsjail_bin" -q "$@" --help >"$T/out" 2>&1; then
		echo "FAIL: valid mapping shorthand was rejected: $*" >&2
		cat "$T/out" >&2
		exit 1
	fi
}

expect_reject --user 1000:1000:0
expect_reject --group 1000:1000:0
expect_reject --uid_mapping 1000:1000:0
expect_reject --gid_mapping 1000:1000:0
expect_accept --user 1000:1000
expect_accept --group 1000:1000

bad_cfg="$T/zero-mapping.cfg"
cat > "$bad_cfg" <<'EOF'
uidmap { inside_id: "1000" outside_id: "1000" count: 0 }
EOF
expect_reject --config "$bad_cfg"

good_cfg="$T/default-mapping.cfg"
cat > "$good_cfg" <<'EOF'
uidmap { inside_id: "1000" outside_id: "1000" }
EOF
expect_accept --config "$good_cfg"

echo "user_mapping_count_test: PASS"
exit 0
