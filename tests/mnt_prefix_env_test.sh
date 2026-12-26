#!/bin/sh
# Regression tests for unset prefix_src_env / prefix_dst_env in mount entries.
# Ensures both legacy (--experimental_mnt=old) and new (--experimental_mnt=new)
# mount backends fail closed on mandatory mounts and skip optional mounts
# instead of overmounting the jail root with default flags (rw, suid, dev, exec).
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-mnt-prefix-env.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

common_mounts='
mount { src: "/bin" dst: "/bin" is_bind: true }
mount { src: "/usr" dst: "/usr" is_bind: true }
mount { src: "/lib" dst: "/lib" is_bind: true }
mount { src: "/lib64" dst: "/lib64" is_bind: true mandatory: false }
mount { src: "/dev/null" dst: "/dev/null" is_bind: true rw: true }
'

cat > "$T/dst_mandatory.cfg" <<EOF
mode: ONCE
mount {
    prefix_dst_env: "NSJAIL_TEST_UNSET_DST"
    dst: "/sub"
    fstype: "tmpfs"
    rw: false
    nosuid: true
    nodev: true
    noexec: true
    options: "size=4194304"
    mandatory: true
}
$common_mounts
EOF

cat > "$T/src_mandatory.cfg" <<EOF
mode: ONCE
mount {
    prefix_src_env: "NSJAIL_TEST_UNSET_SRC"
    src: "/ignored"
    dst: "/sub"
    fstype: "tmpfs"
    rw: false
    nosuid: true
    nodev: true
    noexec: true
    options: "size=4194304"
    mandatory: true
}
$common_mounts
EOF

cat > "$T/dst_optional.cfg" <<EOF
mode: ONCE
mount {
    prefix_dst_env: "NSJAIL_TEST_UNSET_DST"
    dst: "/sub"
    fstype: "tmpfs"
    rw: false
    nosuid: true
    nodev: true
    noexec: true
    options: "size=4194304"
    mandatory: false
}
$common_mounts
EOF

cat > "$T/src_optional.cfg" <<EOF
mode: ONCE
mount {
    prefix_src_env: "NSJAIL_TEST_UNSET_SRC"
    src: "/ignored"
    dst: "/sub"
    fstype: "tmpfs"
    rw: false
    nosuid: true
    nodev: true
    noexec: true
    options: "size=4194304"
    mandatory: false
}
$common_mounts
EOF

cat > "$T/dst_set.cfg" <<EOF
mode: ONCE
mount { dst: "/tmp" fstype: "tmpfs" rw: true }
mount {
    prefix_dst_env: "NSJAIL_TEST_SET_DST"
    dst: "/sub"
    fstype: "tmpfs"
    rw: true
    nosuid: true
    nodev: true
    noexec: true
    options: "size=4194304"
    mandatory: true
}
$common_mounts
EOF

modes="old"
kernel_major=$(uname -r | cut -d. -f1 | sed 's/[^0-9].*//')
kernel_minor=$(uname -r | cut -d. -f2 | sed 's/[^0-9].*//')
if [ "$kernel_major" -gt 6 ] ||
   { [ "$kernel_major" -eq 6 ] && [ "$kernel_minor" -ge 3 ]; }; then
    probe_err=$(LC_ALL=C "$nsjail_bin" --experimental_mnt=new -Mo \
        --user 99999 --group 99999 --disable_proc --chroot / -- /bin/true 2>&1 || true)
    if ! printf '%s\n' "$probe_err" | grep -Fq "fsopen('tmpfs'): Function not implemented"; then
        modes="old new"
    fi
fi

for mode in $modes; do
    # 1. Mandatory mounts with unset prefix_dst_env / prefix_src_env must fail closed.
    for cfg in dst_mandatory src_mandatory; do
        if env -u NSJAIL_TEST_UNSET_DST -u NSJAIL_TEST_UNSET_SRC \
            "$nsjail_bin" --experimental_mnt="$mode" -q \
            --user 99999 --group 99999 --disable_proc \
            --config "$T/$cfg.cfg" -- /bin/true 2>/dev/null; then
            echo "FAIL($mode): $cfg unexpectedly succeeded with unset env var" >&2
            exit 1
        fi
    done

    # 2. Optional mounts with unset prefix_dst_env / prefix_src_env must be skipped
    #    without overmounting / or weakening the read-only jail root.
    for cfg in dst_optional src_optional; do
        env -u NSJAIL_TEST_UNSET_DST -u NSJAIL_TEST_UNSET_SRC \
            "$nsjail_bin" --experimental_mnt="$mode" -q \
            --user 99999 --group 99999 --disable_proc \
            --config "$T/$cfg.cfg" -- \
            /bin/sh -c 'if touch /probe 2>/dev/null; then exit 1; fi; test ! -e /probe && test ! -d /sub' || {
            echo "FAIL($mode): $cfg overmounted / or made root writable" >&2
            exit 1
        }
    done

    # 3. Positive control: set prefix_dst_env mounts /tmp/sub while keeping / read-only.
    NSJAIL_TEST_SET_DST="/tmp" "$nsjail_bin" --experimental_mnt="$mode" -q \
        --user 99999 --group 99999 --disable_proc \
        --config "$T/dst_set.cfg" -- \
        /bin/sh -c 'test -d /tmp/sub && touch /tmp/sub/ok && ! touch /probe 2>/dev/null && test ! -e /probe' || {
        echo "FAIL($mode): dst_set positive control failed" >&2
        exit 1
    }

    # 4. Unsafe path traversal via prefix_dst_env must still fail closed.
    if NSJAIL_TEST_SET_DST="/tmp/.." "$nsjail_bin" --experimental_mnt="$mode" -q \
        --user 99999 --group 99999 --disable_proc \
        --config "$T/dst_set.cfg" -- /bin/true 2>/dev/null; then
        echo "FAIL($mode): path traversal via prefix_dst_env unexpectedly succeeded" >&2
        exit 1
    fi

    # 5. A set-but-empty prefix variable is treated like an unset one: with
    #    dst "" it would otherwise name the jail root itself.
    printf 'mode: ONCE\nmount { prefix_dst_env: "NSJAIL_TEST_EMPTY_DST" dst: "" fstype: "tmpfs" rw: true mandatory: true }\n%s\n' \
        "$common_mounts" > "$T/dst_empty_mandatory.cfg"
    printf 'mode: ONCE\nmount { prefix_dst_env: "NSJAIL_TEST_EMPTY_DST" dst: "" fstype: "tmpfs" rw: true mandatory: false }\n%s\n' \
        "$common_mounts" > "$T/dst_empty_optional.cfg"
    printf 'mode: ONCE\nmount { prefix_src_env: "NSJAIL_TEST_EMPTY_SRC" src: "/usr" dst: "/sub" is_bind: true mandatory: true }\n%s\n' \
        "$common_mounts" > "$T/src_empty_mandatory.cfg"
    for cfg in dst_empty_mandatory src_empty_mandatory; do
        if NSJAIL_TEST_EMPTY_DST="" NSJAIL_TEST_EMPTY_SRC="" \
            "$nsjail_bin" --experimental_mnt="$mode" -q \
            --user 99999 --group 99999 --disable_proc \
            --config "$T/$cfg.cfg" -- /bin/true 2>/dev/null; then
            echo "FAIL($mode): $cfg unexpectedly succeeded with an empty env var" >&2
            exit 1
        fi
    done
    NSJAIL_TEST_EMPTY_DST="" "$nsjail_bin" --experimental_mnt="$mode" -q \
        --user 99999 --group 99999 --disable_proc \
        --config "$T/dst_empty_optional.cfg" -- \
        /bin/sh -c 'if touch /probe 2>/dev/null; then exit 1; fi; test ! -e /probe' || {
        echo "FAIL($mode): dst_empty_optional overmounted / or made root writable" >&2
        exit 1
    }

    echo "PASS: mnt_prefix_env_test ($mode)"
done
