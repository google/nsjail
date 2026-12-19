#!/bin/sh
# A bind mount with an empty source must be rejected instead of falling back to
# the literal path "none" (which the legacy backend previously bind-mounted
# from the host root when /none existed).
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

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-empty-bind.XXXXXXXX")
created_none=0
cleanup() {
    rm -rf "$T"
    if [ "$created_none" -eq 1 ]; then
        rm -rf /none
    fi
}
trap cleanup EXIT HUP INT TERM

if [ -e /none ] || [ -L /none ]; then
    echo "SKIP: /none already exists"
    exit 77
fi
mkdir -m 0755 /none
printf 'unexpected-empty-bind-source\n' > /none/marker
created_none=1

mkdir -p "$T/target"
cat > "$T/bind_empty.cfg" <<CFG
mode: ONCE
mount {
    dst: "$T/target"
    is_bind: true
}
CFG

modes="old"
if "$nsjail_bin" --experimental_mnt=new -q -Mo --chroot / --disable_proc -- /bin/true \
    >/dev/null 2>&1; then
    modes="old new"
fi

for mode in $modes; do
    log="$T/$mode.log"
    if "$nsjail_bin" --experimental_mnt="$mode" -q -Mo --chroot / --disable_proc \
        --config "$T/bind_empty.cfg" -- /bin/sh -c "test -f '$T/target/marker'" \
        >"$log" 2>&1; then
        echo "FAIL($mode): empty bind source mounted host /none" >&2
        cat "$log" >&2
        exit 1
    fi
    if ! grep -Fq "empty source path" "$log"; then
        echo "FAIL($mode): empty bind source did not report the expected diagnostic" >&2
        cat "$log" >&2
        exit 1
    fi
done

echo "bind_empty_source_test: PASS"
