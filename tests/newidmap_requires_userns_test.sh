#!/bin/sh
# uidmap/gidmap entries using newuidmap/newgidmap are ignored when
# CLONE_NEWUSER is disabled; reject them instead of silently dropping the
# requested mappings.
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

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-newidmap-userns.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

NO_NS="--disable_clone_newuser --disable_clone_newns --disable_clone_newpid --disable_clone_newipc --disable_clone_newuts --disable_clone_newcgroup --disable_clone_newnet --disable_proc"

# Control: simple run without mappings works with namespaces disabled.
"$nsjail_bin" -q -Mo $NO_NS -- /bin/true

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

cat > "$T/uidmap.cfg" <<'CFG'
mode: ONCE
clone_newuser: false
uidmap {
    inside_id: "0"
    outside_id: "0"
    use_newidmap: true
}
CFG
expect_rejected uidmap "uidmap use_newidmap requires CLONE_NEWUSER" \
    --config "$T/uidmap.cfg" $NO_NS -- /bin/true

cat > "$T/gidmap.cfg" <<'CFG'
mode: ONCE
clone_newuser: false
gidmap {
    inside_id: "0"
    outside_id: "0"
    use_newidmap: true
}
CFG
expect_rejected gidmap "gidmap use_newidmap requires CLONE_NEWUSER" \
    --config "$T/gidmap.cfg" $NO_NS -- /bin/true

expect_rejected cli_uid_mapping "requires CLONE_NEWUSER" \
    --uid_mapping 0:0 $NO_NS -- /bin/true

echo "newidmap_requires_userns_test: PASS"
