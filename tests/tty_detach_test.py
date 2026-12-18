#!/usr/bin/env python3
"""Regression test for: setsid() returning EPERM because nsjail is already a session
leader (e.g. nsjail running as PID 1 of its own PID namespace, as when it's the
entrypoint of `docker run -it`) used to leave any already-acquired controlling
terminal attached to the sandboxed process, even though nsjail's default (no
--skip_setsid) behaviour is supposed to guarantee none.

Reproduces the precondition directly: become a session leader with no controlling
terminal, then open a pty slave without O_NOCTTY to auto-acquire it as one (the
same thing a container runtime effectively arranges for `docker run -it`), then
exec nsjail.
"""
import os
import pty
import sys


def main() -> int:
    nsjail_bin = sys.argv[1] if len(sys.argv) > 1 else "./nsjail"
    if not os.path.isfile(nsjail_bin) or not os.access(nsjail_bin, os.X_OK):
        print(f"FAIL: nsjail binary not found at '{nsjail_bin}'", file=sys.stderr)
        return 1

    master_fd, slave_fd = pty.openpty()
    slave_path = os.ttyname(slave_fd)
    os.close(slave_fd)
    err_r, err_w = os.pipe()

    pid = os.fork()
    if pid == 0:
        # Child: become a session leader with no controlling terminal yet, then open
        # the pty slave WITHOUT O_NOCTTY to auto-acquire it as one - matches how
        # nsjail ends up PID 1 of its own session with a real pty already attached.
        os.close(err_r)
        os.setsid()
        fd = os.open(slave_path, os.O_RDWR)
        os.dup2(fd, 0)
        os.dup2(fd, 1)
        os.dup2(err_w, 2)
        if fd > 2:
            os.close(fd)
        os.close(err_w)
        os.execvp(
            nsjail_bin,
            [
                nsjail_bin, "-q", "-Me", "--disable_clone_newuser", "--chroot", "/",
                "--", "/bin/sh", "-c",
                # A bare 'exec 3<>/dev/tty' is POSIX-mandated to terminate a
                # non-interactive shell outright if the redirection fails - wrap it
                # in a subshell so only the subshell dies and the exit status can
                # still be chained normally.
                "(exec 3<>/dev/tty) 2>/dev/null && echo HAS_CTTY || echo NO_CTTY",
            ],
        )
        os._exit(127)

    os.close(err_w)
    stderr_chunks = []
    while True:
        try:
            chunk = os.read(err_r, 4096)
        except OSError:
            break
        if not chunk:
            break
        stderr_chunks.append(chunk)

    output_chunks = []
    while True:
        try:
            chunk = os.read(master_fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        output_chunks.append(chunk)
    os.waitpid(pid, 0)
    text = b"".join(output_chunks).decode(errors="replace")
    print(text, end="")

    if "HAS_CTTY" in text:
        print(
            "FAIL: sandboxed process retained a controlling terminal despite the "
            "default setsid() detachment",
            file=sys.stderr,
        )
        return 1
    if "NO_CTTY" not in text:
        stderr_text = b"".join(stderr_chunks).decode(errors="replace")
        print(
            f"FAIL: unexpected output, nsjail stderr was: {stderr_text!r}",
            file=sys.stderr,
        )
        return 1
    print("PASS: sandboxed process has no controlling terminal")
    return 0


if __name__ == "__main__":
    sys.exit(main())
