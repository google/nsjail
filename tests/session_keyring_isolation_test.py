#!/usr/bin/env python3
"""Test session-keyring isolation for every nsjail execution mode."""

import selectors
import socket
import subprocess
import sys
import time


PASS = "PASS: inherited session-keyring canary is not visible"
VULNERABLE = "VULNERABLE: inherited session-keyring canary is visible"


class KeyringTestSkipped(Exception):
    pass


def available_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def skip_if_unavailable(output):
    if "SKIP:" in output:
        raise KeyringTestSkipped(output.strip())


def assert_isolated(mode, output, returncode):
    skip_if_unavailable(output)
    if VULNERABLE in output or PASS not in output or returncode != 0:
        raise RuntimeError(f"{mode} isolation failed (exit={returncode}):\n{output}")
    print(f"PASS: {mode} session-keyring isolation")


def run_one_shot(nsjail, test_binary, mode):
    command = [
        test_binary,
        "--server",
        nsjail,
        "-q",
        mode,
        "--disable_clone_newnet",
        "--chroot",
        "/",
        "--",
        test_binary,
        "--probe",
    ]
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=20,
        check=False,
    )
    assert_isolated(mode, result.stdout, result.returncode)


def run_rerun(nsjail, test_binary):
    command = [
        test_binary,
        "--server",
        nsjail,
        "-q",
        "-Mr",
        "--disable_clone_newnet",
        "--chroot",
        "/",
        "--",
        test_binary,
    ]
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    output = []
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    try:
        process.stdin.write("seed\nprobe\n")
        process.stdin.flush()
        process.stdin.close()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            for key, _ in selector.select(timeout=0.25):
                line = key.fileobj.readline()
                if not line:
                    continue
                output.append(line)
                text = "".join(output)
                skip_if_unavailable(text)
                if VULNERABLE in text:
                    raise RuntimeError(f"-Mr isolation failed:\n{text}")
                if PASS in text:
                    print("PASS: -Mr session-keyring isolation")
                    return
            if process.poll() is not None:
                output.append(process.stdout.read())
                break
        text = "".join(output)
        if PASS in text and VULNERABLE not in text:
            print("PASS: -Mr session-keyring isolation")
            return
        raise RuntimeError(f"-Mr isolation failed or timed out:\n{text}")
    finally:
        selector.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process.stdout is not None:
            process.stdout.close()


def run_listen(nsjail, test_binary, explicit_keyctl_allow):
    port = available_port()
    command = [
        test_binary,
        "--server",
        nsjail,
        "-q",
        "-Ml",
        "--bindhost",
        "127.0.0.1",
        "--port",
        str(port),
        "--disable_clone_newnet",
        "--chroot",
        "/",
    ]
    if explicit_keyctl_allow:
        command.extend(["--seccomp_string", "ALLOW { keyctl } DEFAULT ALLOW"])
    command.extend(["--", test_binary])
    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )

    def request(role):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                output = process.communicate()[0]
                skip_if_unavailable(output)
                raise RuntimeError(f"nsjail exited before {role}:\n{output}")
            try:
                conn = socket.create_connection(("127.0.0.1", port), timeout=0.5)
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError(f"timed out connecting for {role}")

        try:
            conn.settimeout(10)
            conn.sendall(role.encode() + b"\n")
            output = bytearray()
            while True:
                try:
                    chunk = conn.recv(4096)
                except ConnectionResetError:
                    break
                if not chunk:
                    break
                output.extend(chunk)
            return output.decode(errors="replace")
        finally:
            conn.close()

    try:
        seed_output = request("seed")
        skip_if_unavailable(seed_output)
        if "PASS: seed request transferred its canary keyring to the supervisor" not in seed_output:
            raise RuntimeError(f"LISTEN seed failed:\n{seed_output}")
        probe_output = request("probe")
        assert_isolated(f"-Ml explicit_keyctl_allow={explicit_keyctl_allow}", probe_output, 0)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process.stdout is not None:
            process.stdout.close()


def run_selective_enosys(nsjail, test_binary):
    command = [
        test_binary,
        "--server",
        "--seccomp-enosys",
        nsjail,
        "-q",
        "-Mr",
        "--disable_clone_newnet",
        "--chroot",
        "/",
        "--",
        test_binary,
        "--probe",
    ]
    process = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    output = []
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    try:
        process.stdin.write("probe\n")
        process.stdin.flush()
        process.stdin.close()
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                output.append(process.stdout.read())
                break
            for key, _ in selector.select(timeout=0.25):
                line = key.fileobj.readline()
                if not line:
                    continue
                output.append(line)
                text = "".join(output)
                skip_if_unavailable(text)
                if VULNERABLE in line:
                    raise RuntimeError(
                        f"selective ENOSYS filter bypassed isolation:\n{text}"
                    )
        text = "".join(output)
        if process.poll() is None:
            raise RuntimeError(f"selective ENOSYS test timed out:\n{text}")
        if VULNERABLE in text:
            raise RuntimeError(f"selective ENOSYS filter bypassed isolation:\n{text}")
        if process.returncode == 0:
            raise RuntimeError(
                f"worker unexpectedly ran despite the failed join syscall:\n{text}"
            )
        if "keyctl(KEYCTL_JOIN_SESSION_KEYRING)" not in text:
            raise RuntimeError(f"worker failed for an unexpected reason:\n{text}")
        print(
            "PASS: selective ENOSYS caused worker startup failure "
            f"(exit={process.returncode})"
        )
    finally:
        selector.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process.stdout is not None:
            process.stdout.close()


def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} NSJAIL TEST_BINARY")
    nsjail, test_binary = sys.argv[1:]
    try:
        run_listen(nsjail, test_binary, explicit_keyctl_allow=False)
        run_listen(nsjail, test_binary, explicit_keyctl_allow=True)
        run_rerun(nsjail, test_binary)
        run_one_shot(nsjail, test_binary, "-Mo")
        run_one_shot(nsjail, test_binary, "-Me")
        run_selective_enosys(nsjail, test_binary)
    except KeyringTestSkipped as skipped:
        print(skipped)


if __name__ == "__main__":
    main()
