#!/bin/sh
# Closed default stdio descriptors must not be repossessed by nsjail's
# internal file descriptors and handed to the sandboxee.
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

fail=0

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-closed-stdio.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM
chmod 0755 "$T"
cat > "$T/fd2_probe.c" <<'EOF'
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
    errno = 0;
    if (fcntl(STDERR_FILENO, F_GETFD) == -1) {
        printf("fd2=%s\n", errno == EBADF ? "EBADF" : "ERRNO");
        return 1;
    }
    char buf[4096];
    ssize_t n = readlink("/proc/self/fd/2", buf, sizeof(buf) - 1);
    if (n < 0) {
        printf("fd2=UNREADABLE\n");
        return 2;
    }
    buf[n] = '\0';
    printf("fd2=%s\n", buf);
    return 3;
}
EOF
cc -O2 -Wall -o "$T/fd2_probe" "$T/fd2_probe.c"
chmod 0755 "$T/fd2_probe"

# With stderr closed, --execute_fd must not open the executable into fd 2.
# If it does, containMakeFdsCOE clears FD_CLOEXEC on fd 2 and the sandboxee
# inherits an O_PATH descriptor for the host executable.  Probe with a tiny
# helper that does not reopen stderr, unlike a shell.
set +e
out=$("$nsjail_bin" -q -Mo --chroot / --user 99999 --group 99999 --execute_fd -- \
    "$T/fd2_probe" 2>&-)
rc=$?
set -e
# A closed fd 2 is expected, or /dev/null if nsjail deliberately maps closed
# default stdio slots; the leaked descriptor here is the host executable path.
case "$rc:$out" in
1:fd2=EBADF | 3:fd2=/dev/null) ;;
*)
    echo "FAIL: sandboxee inherited host exec_fd as stdio fd 2 (rc=$rc out='$out')" >&2
    fail=1
    ;;
esac

# With stderr closed, the parent/child sync socketpair must not occupy fd 2.
# Otherwise the sandboxee inherits it and keeps runChild() blocked until the
# sandboxee exits, bypassing --time_limit enforcement.
start=$(date +%s)
set +e
"$nsjail_bin" -q -Mo --chroot / --user 99999 --group 99999 --time_limit 1 -- \
    /bin/sleep 6 >/dev/null 2>&-
rc=$?
set -e
end=$(date +%s)
elapsed=$((end - start))
echo "time_limit check: rc=$rc elapsed=${elapsed}s"
if [ "$rc" -eq 0 ] || [ "$elapsed" -gt 4 ]; then
    echo "FAIL: --time_limit=1 was not enforced with stderr closed (rc=$rc elapsed=${elapsed}s)" >&2
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    echo "closed_stdio_internal_fd_test: FAIL" >&2
    exit 1
fi
echo "closed_stdio_internal_fd_test: PASS"
