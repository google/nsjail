#!/bin/sh
# Regression tests for fail-closed mount flags and options on both CLI (-R/-B)
# and protobuf config files across legacy (--experimental_mnt=old) and new
# (--experimental_mnt=new) mount backends.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-mnt-flags.XXXXXXXX")
cleanup() {
    chmod -R u+w "$T" 2>/dev/null || :
    rm -rf "$T"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$T/ro_src" "$T/rw_src"
cat > "$T/ro_src/run.sh" <<'EOF'
#!/bin/sh
echo ran
EOF
chmod 0755 "$T/ro_src/run.sh"
cp "$T/ro_src/run.sh" "$T/rw_src/run.sh"
chmod 0755 "$T/rw_src/run.sh"

host_tmp_noexec=false
if ! "$T/ro_src/run.sh" >/dev/null 2>&1; then
    host_tmp_noexec=true
fi

cat > "$T/cfg_ro_relax.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount { dst: "/tmp" fstype: "tmpfs" rw: true }
mount { src: "$T/rw_src" dst: "/tmp/dst" is_bind: true rw: false options: "rw" }
EOF

cat > "$T/cfg_noexec_relax.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount { dst: "/tmp" fstype: "tmpfs" rw: true }
mount { src: "$T/rw_src" dst: "/tmp/dst" is_bind: true rw: true noexec: true options: "exec" }
EOF

cat > "$T/cfg_nosuid_relax.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount { dst: "/tmp" fstype: "tmpfs" rw: true }
mount { src: "$T/rw_src" dst: "/tmp/dst" is_bind: true rw: true nosuid: true options: "suid" }
EOF

cat > "$T/cfg_nodev_relax.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount { dst: "/tmp" fstype: "tmpfs" rw: true }
mount { src: "$T/rw_src" dst: "/tmp/dst" is_bind: true rw: true nodev: true options: "dev" }
EOF

cat > "$T/cfg_typo.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount { dst: "/tmp" fstype: "tmpfs" rw: true }
mount { src: "$T/rw_src" dst: "/tmp/dst" is_bind: true rw: true options: "noexc" }
EOF

cat > "$T/cfg_src_content_typo.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount { dst: "/tmp" fstype: "tmpfs" rw: true }
mount { dst: "/tmp/dyn" src_content: "hello\n" options: "noexc" }
EOF

cat > "$T/cfg_tmpfs_exec.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount { dst: "/tmp" fstype: "tmpfs" rw: true options: "size=4194304" }
EOF

cat > "$T/cfg_tmpfs_noexec.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount {
    dst: "/tmp"
    fstype: "tmpfs"
    rw: true
    noexec: true
    nosuid: true
    nodev: true
    options: "size=4194304"
}
EOF

cat > "$T/cfg_tmpfs_relax.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount {
    dst: "/tmp"
    fstype: "tmpfs"
    rw: true
    noexec: true
    options: "size=4194304,exec"
}
EOF

check_mountinfo_fn='
check_mountinfo() {
    target="$1"
    require_proc="$2"
    shift 2
    if [ ! -r /proc/self/mountinfo ]; then
        if [ "$require_proc" = true ]; then
            echo "mountinfo unreadable for $target" >&2
            return 1
        fi
        return 0
    fi
    opts=""
    while read -r _id _pid _majmin _root mp mopts _rest; do
        if [ "$mp" = "$target" ]; then
            opts="$mopts"
        fi
    done < /proc/self/mountinfo
    if [ -z "$opts" ]; then
        echo "mountinfo entry missing for $target" >&2
        return 1
    fi
    for flag in "$@"; do
        case ",$opts," in
            *,"$flag",*) ;;
            *)
                echo "mountinfo for $target missing $flag (opts=$opts)" >&2
                return 1
                ;;
        esac
    done
}
'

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
    proc_flag="--disable_proc"
    require_proc=false
    if "$nsjail_bin" --experimental_mnt="$mode" -q -Mo \
        --user 99999 --group 99999 --chroot / --proc_path=/proc -- \
        /bin/sh -c 'test -r /proc/self/mountinfo' >/dev/null 2>&1; then
        proc_flag="--proc_path=/proc"
        require_proc=true
    fi

    # 1. -R src:dst:noexec,nosuid,nodev enforces RO + blocks executing a script inside dst
    #    (positive control without noexec executes cleanly when host $T allows exec).
    if [ "$host_tmp_noexec" = false ]; then
        rc=0
        got=$("$nsjail_bin" --experimental_mnt="$mode" -q -Mo \
            --user 99999 --group 99999 --disable_proc \
            --chroot / -T /tmp -R "$T/ro_src:/tmp/ro_exec" -- \
            /bin/sh -c '/tmp/ro_exec/run.sh') || rc=$?
        if [ "$rc" -ne 0 ] || [ "$got" != "ran" ]; then
            echo "FAIL($mode): -R positive control failed (rc=$rc, got='$got')" >&2
            exit 1
        fi
    fi

    "$nsjail_bin" --experimental_mnt="$mode" -q -Mo \
        --user 99999 --group 99999 "$proc_flag" \
        --chroot / -T /tmp -R "$T/ro_src:/tmp/ro_noexec:noexec,nosuid,nodev" -- \
        /bin/sh -c "$check_mountinfo_fn"'
            test -f /tmp/ro_noexec/run.sh || exit 10
            if touch /tmp/ro_noexec/probe 2>/dev/null; then exit 11; fi
            if /tmp/ro_noexec/run.sh 2>/dev/null; then exit 12; fi
            check_mountinfo /tmp/ro_noexec "$1" ro nosuid nodev noexec || exit 13
        ' sh "$require_proc" || {
        echo "FAIL($mode): -R src:dst:noexec,nosuid,nodev did not enforce RO+noexec+nosuid+nodev" >&2
        exit 1
    }

    # 2. -B src:dst:noexec,nosuid,nodev allows writing + blocks executing scripts inside dst.
    if [ "$host_tmp_noexec" = false ]; then
        rc=0
        got=$("$nsjail_bin" --experimental_mnt="$mode" -q -Mo \
            --user 99999 --group 99999 --disable_proc \
            --chroot / -T /tmp -B "$T/rw_src:/tmp/rw_exec" -- \
            /bin/sh -c '/tmp/rw_exec/run.sh') || rc=$?
        if [ "$rc" -ne 0 ] || [ "$got" != "ran" ]; then
            echo "FAIL($mode): -B positive control failed (rc=$rc, got='$got')" >&2
            exit 1
        fi
    fi

    "$nsjail_bin" --experimental_mnt="$mode" -q -Mo \
        --user 99999 --group 99999 "$proc_flag" \
        --chroot / -T /tmp -B "$T/rw_src:/tmp/rw_noexec:noexec,nosuid,nodev" -- \
        /bin/sh -c "$check_mountinfo_fn"'
            test -f /tmp/rw_noexec/run.sh || exit 10
            touch /tmp/rw_noexec/write_ok && rm -f /tmp/rw_noexec/write_ok || exit 11
            if /tmp/rw_noexec/run.sh 2>/dev/null; then exit 12; fi
            printf "#!/bin/sh\necho created\n" > /tmp/rw_noexec/created.sh || exit 13
            chmod 0755 /tmp/rw_noexec/created.sh || exit 14
            if /tmp/rw_noexec/created.sh 2>/dev/null; then
                rm -f /tmp/rw_noexec/created.sh
                exit 15
            fi
            rm -f /tmp/rw_noexec/created.sh
            check_mountinfo /tmp/rw_noexec "$1" rw nosuid nodev noexec || exit 16
        ' sh "$require_proc" || {
        echo "FAIL($mode): -B src:dst:noexec,nosuid,nodev did not allow RW + enforce noexec+nosuid+nodev" >&2
        exit 1
    }

    # 3-5. Config mounts attempting to relax required flags or passing invalid bind/src_content
    #      options must fail closed with an explicit mount-option error.
    for cfg in cfg_ro_relax cfg_noexec_relax cfg_nosuid_relax cfg_nodev_relax cfg_typo cfg_src_content_typo cfg_tmpfs_relax; do
        rc=0
        err_out=$("$nsjail_bin" --experimental_mnt="$mode" -q \
            --user 99999 --group 99999 --disable_proc \
            --config "$T/$cfg.cfg" -- /bin/true 2>&1) || rc=$?
        if [ "$rc" -eq 0 ]; then
            echo "FAIL($mode): $cfg unexpectedly succeeded" >&2
            exit 1
        fi
        if ! printf '%s\n' "$err_out" | grep -Fq "Invalid mount options"; then
            echo "FAIL($mode): $cfg failed without expected error (rc=$rc, stderr='$err_out')" >&2
            exit 1
        fi
    done

    # 6. .cfg tmpfs with noexec/nosuid/nodev blocks executing a script created inside it,
    #    while control tmpfs without noexec succeeds.
    rc=0
    got=$("$nsjail_bin" --experimental_mnt="$mode" -q \
        --user 99999 --group 99999 --disable_proc \
        --config "$T/cfg_tmpfs_exec.cfg" -- \
        /bin/sh -c 'printf "#!/bin/sh\necho tmpfs-ok\n" > /tmp/s.sh && chmod 0755 /tmp/s.sh && /tmp/s.sh') || rc=$?
    if [ "$rc" -ne 0 ] || [ "$got" != "tmpfs-ok" ]; then
        echo "FAIL($mode): control tmpfs script execution failed (rc=$rc, got='$got')" >&2
        exit 1
    fi

    "$nsjail_bin" --experimental_mnt="$mode" -q \
        --user 99999 --group 99999 \
        --config "$T/cfg_tmpfs_noexec.cfg" "$proc_flag" -- \
        /bin/sh -c "$check_mountinfo_fn"'
            printf "#!/bin/sh\necho tmpfs-ok\n" > /tmp/s.sh || exit 10
            chmod 0755 /tmp/s.sh || exit 11
            if /tmp/s.sh 2>/dev/null; then exit 12; fi
            check_mountinfo /tmp "$1" rw nosuid nodev noexec || exit 13
        ' sh "$require_proc" || {
        echo "FAIL($mode): noexec tmpfs failed to enforce noexec+nosuid+nodev" >&2
        exit 1
    }

    echo "PASS: mnt_flags_test ($mode)"
done
