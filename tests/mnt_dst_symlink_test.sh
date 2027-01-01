#!/bin/sh
# Regression tests for mount-destination symlink containment and RO overmounts.
# Covers both legacy (--experimental_mnt=old) and new (--experimental_mnt=new)
# mount backends:
#   1. Dangling/existing leaf file symlinks planted in an earlier bind-mounted
#      src must not cause host file creation or follow the symlink (both bind
#      mounts and src_content).
#   2. Intermediate symlinks and leaf directory symlinks in mount destinations
#      must fail closed with a clear diagnostic (including mandatory:false and
#      is_symlink mounts).
#   3. Legitimate single-file RO bind mount over an existing file inside an
#      earlier RO (and non-writable 0555) bind-mounted directory must succeed.
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-mnt-dst-symlink.XXXXXXXX")
cleanup() {
    chmod -R u+w "$T" 2>/dev/null || :
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$T/work" "$T/hostside/existing_dir" "$T/ro_root/real" "$T/srcdir"
printf 'orig\n' > "$T/ro_root/real/target_file"
printf 'secret\n' > "$T/ro_root/real/unreadable"
chmod 0000 "$T/ro_root/real/unreadable"
printf 'override\n' > "$T/override.txt"
printf 'host-existing\n' > "$T/hostside/existing_file"
ln -s "$T/hostside/ESCAPE_FILE" "$T/work/dangling_file"
ln -s "$T/hostside/ESCAPE_DYN" "$T/work/dangling_dyn"
ln -s "$T/hostside/ESCAPE_DIR" "$T/work/dangling_dir"
ln -s "$T/hostside/existing_file" "$T/work/existing_file_link"
ln -s "$T/hostside/existing_dir" "$T/work/existing_dir_link"
ln -s "$T/hostside" "$T/work/interm_dir"
ln -s "$T/hostside" "$T/ro_root/out-link"
chmod 0555 "$T/ro_root/real" "$T/ro_root"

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
    rm -f "$T/hostside/ESCAPE_FILE" "$T/hostside/ESCAPE_DYN" \
          "$T/hostside/ESCAPE_INTERM" "$T/hostside/NONMAND" \
          "$T/hostside/SYM_ESCAPE" "$T/hostside/target_file"
    rm -rf "$T/hostside/ESCAPE_DIR"

    # 1a. Dangling leaf file symlink in bind-mounted work dir: must NOT create
    #     host target, and inside the jail must present the bind-mounted file RO.
    got=$("$nsjail_bin" --experimental_mnt="$mode" -q -Mo \
        --user 99999 --group 99999 --disable_proc \
        --chroot / -T /tmp -B "$T/work:/tmp/work" \
        -R "$T/override.txt:/tmp/work/dangling_file" -- \
        /bin/sh -c 'cat /tmp/work/dangling_file && ! touch /tmp/work/dangling_file 2>/dev/null')
    if [ "$got" != "override" ] || [ -e "$T/hostside/ESCAPE_FILE" ]; then
        echo "FAIL($mode): dangling leaf file symlink escape or wrong content (got='$got')" >&2
        exit 1
    fi

    # 1b. src_content targeting a dangling leaf symlink: must NOT create host target.
    cat > "$T/dyn.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount { dst: "/tmp" fstype: "tmpfs" rw: true }
mount { src: "$T/work" dst: "/tmp/work" is_bind: true rw: true }
mount { src_content: "from-dyn\n" dst: "/tmp/work/dangling_dyn" }
EOF
    got=$("$nsjail_bin" --experimental_mnt="$mode" -q \
        --user 99999 --group 99999 --disable_proc --config "$T/dyn.cfg" -- \
        /bin/sh -c 'cat /tmp/work/dangling_dyn && ! touch /tmp/work/dangling_dyn 2>/dev/null')
    if [ "$got" != "from-dyn" ] || [ -e "$T/hostside/ESCAPE_DYN" ]; then
        echo "FAIL($mode): src_content dangling symlink escape (got='$got')" >&2
        exit 1
    fi

    # 1c. Existing host file symlink: must mount directly over the symlink inode
    #     rather than following it to the host path.
    got=$("$nsjail_bin" --experimental_mnt="$mode" -q -Mo \
        --user 99999 --group 99999 --disable_proc \
        --chroot / -T /tmp -B "$T/work:/tmp/work" \
        -R "$T/override.txt:/tmp/work/existing_file_link" -- \
        /bin/sh -c 'test ! -L /tmp/work/existing_file_link && cat /tmp/work/existing_file_link')
    if [ "$got" != "override" ] || [ "$(cat "$T/hostside/existing_file")" != "host-existing" ]; then
        echo "FAIL($mode): existing file symlink was followed (got='$got')" >&2
        exit 1
    fi

    # 2a. Intermediate symlink in RW bind-mounted dir: must fail closed with clear
    #     symlink diagnostic and create nothing in the symlink target.
    err=$("$nsjail_bin" --experimental_mnt="$mode" -Mo \
        --user 99999 --group 99999 --disable_proc \
        --chroot / -T /tmp -B "$T/work:/tmp/work" \
        -R "$T/override.txt:/tmp/work/interm_dir/ESCAPE_INTERM" -- /bin/true 2>&1) && {
        echo "FAIL($mode): intermediate symlink mount unexpectedly succeeded" >&2
        exit 1
    }
    echo "$err" | grep -q "Refusing to traverse symlink component 'interm_dir'" || {
        echo "FAIL($mode): missing clear symlink diagnostic: $err" >&2
        exit 1
    }
    if [ -e "$T/hostside/ESCAPE_INTERM" ]; then
        echo "FAIL($mode): intermediate symlink created host file" >&2
        exit 1
    fi

    # 2b. Intermediate symlink in RO 0555 bind-mounted dir:
    #     must fail closed with clear symlink diagnostic, not cryptic ENOTDIR/EROFS.
    err=$("$nsjail_bin" --experimental_mnt="$mode" -Mo \
        --user 99999 --group 99999 --disable_proc \
        --chroot / -T /tmp -R "$T/ro_root:/tmp/ro_dst" \
        -R "$T/override.txt:/tmp/ro_dst/out-link/target_file" -- /bin/true 2>&1) && {
        echo "FAIL($mode): RO intermediate symlink mount unexpectedly succeeded" >&2
        exit 1
    }
    echo "$err" | grep -q "Refusing to traverse symlink component 'out-link'" || {
        echo "FAIL($mode): missing clear symlink diagnostic for RO dir: $err" >&2
        exit 1
    }
    if [ -e "$T/hostside/target_file" ]; then
        echo "FAIL($mode): RO intermediate symlink created host file" >&2
        exit 1
    fi

    # 2c. mandatory:false with intermediate symlink: jail starts, host untouched.
    cat > "$T/nonmand.cfg" <<EOF
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount { dst: "/tmp" fstype: "tmpfs" rw: true }
mount { src: "$T/work" dst: "/tmp/work" is_bind: true rw: true }
mount { src: "$T/override.txt" dst: "/tmp/work/interm_dir/NONMAND" is_bind: true mandatory: false }
EOF
    "$nsjail_bin" --experimental_mnt="$mode" -q \
        --user 99999 --group 99999 --disable_proc --config "$T/nonmand.cfg" -- /bin/true
    if [ -e "$T/hostside/NONMAND" ]; then
        echo "FAIL($mode): mandatory:false intermediate symlink created host file" >&2
        exit 1
    fi

    # 2d. is_symlink under intermediate symlink: must fail closed, host untouched.
    "$nsjail_bin" --experimental_mnt="$mode" -q -Mo \
        --user 99999 --group 99999 --disable_proc \
        --chroot / -T /tmp -B "$T/work:/tmp/work" \
        -s "/etc/passwd:/tmp/work/interm_dir/SYM_ESCAPE" -- /bin/true 2>/dev/null && {
        echo "FAIL($mode): is_symlink under intermediate symlink unexpectedly succeeded" >&2
        exit 1
    }
    if [ -L "$T/hostside/SYM_ESCAPE" ] || [ -e "$T/hostside/SYM_ESCAPE" ]; then
        echo "FAIL($mode): is_symlink escaped through intermediate symlink" >&2
        exit 1
    fi

    # 2e. Leaf directory symlink (dangling, existing, and trailing-slash): must
    #     fail closed with clear diagnostic and create nothing on host.
    for dst in /tmp/work/dangling_dir /tmp/work/dangling_dir/ /tmp/work/existing_dir_link; do
        err=$("$nsjail_bin" --experimental_mnt="$mode" -Mo \
            --user 99999 --group 99999 --disable_proc \
            --chroot / -T /tmp -B "$T/work:/tmp/work" \
            -R "$T/srcdir:$dst" -- /bin/true 2>&1) && {
            echo "FAIL($mode): dir mount onto symlink '$dst' unexpectedly succeeded" >&2
            exit 1
        }
        echo "$err" | grep -q "Refusing to follow symlink at directory mount destination" || {
            echo "FAIL($mode): missing clear dir symlink diagnostic for '$dst': $err" >&2
            exit 1
        }
    done
    if [ -e "$T/hostside/ESCAPE_DIR" ]; then
        echo "FAIL($mode): leaf dir symlink created host directory" >&2
        exit 1
    fi

    # 2f. Embedded NUL in mount destination must fail closed on both backends.
    cat > "$T/nul.cfg" <<'EOF'
mode: ONCE
mount { src: "/" dst: "/" is_bind: true }
mount { dst: "/tmp\000/../../etc" fstype: "tmpfs" rw: true }
EOF
    "$nsjail_bin" --experimental_mnt="$mode" -q \
        --user 99999 --group 99999 --disable_proc --config "$T/nul.cfg" -- /bin/true 2>/dev/null && {
        echo "FAIL($mode): embedded NUL mount destination unexpectedly succeeded" >&2
        exit 1
    }

    # 3. Legitimate single-file RO bind mount over existing file (both normal
    #    and mode-0000) inside an earlier RO non-writable (0555) bind-mounted dir.
    for target in target_file unreadable; do
        got=$("$nsjail_bin" --experimental_mnt="$mode" -q -Mo \
            --user 99999 --group 99999 --disable_proc \
            --chroot / -T /tmp -R "$T/ro_root:/tmp/ro_dst" \
            -R "$T/override.txt:/tmp/ro_dst/real/$target" -- \
            /bin/sh -c "cat /tmp/ro_dst/real/$target && ! touch /tmp/ro_dst/real/$target 2>/dev/null")
        if [ "$got" != "override" ]; then
            echo "FAIL($mode): RO bind over existing file '$target' failed (got='$got')" >&2
            exit 1
        fi
    done

    echo "PASS: mnt_dst_symlink_test ($mode)"
done
