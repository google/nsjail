#!/usr/bin/env python3
"""Exercise session-keyring isolation across sequential LISTEN requests."""

import socket
import subprocess
import sys
import time


class KeyringTestSkipped(Exception):
    pass


def available_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def run_case(nsjail, test_binary, allow_keyctl):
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
    if allow_keyctl:
        command.extend(["--seccomp_string", "ALLOW { keyctl } DEFAULT ALLOW"])
    command.extend(["--", test_binary])

    process = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )

    def request(role):
        deadline = time.monotonic() + 10
        conn = None
        while time.monotonic() < deadline:
            if process.poll() is not None:
                output = process.communicate()[0]
                if output.strip().startswith("SKIP:"):
                    raise KeyringTestSkipped(output.strip())
                raise RuntimeError(f"nsjail exited before {role} request:\n{output}")
            try:
                conn = socket.create_connection(("127.0.0.1", port), timeout=0.5)
                break
            except OSError:
                time.sleep(0.05)
        if conn is None:
            raise RuntimeError(f"timed out connecting for {role} request")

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
        transfer_succeeded = (
            "PASS: seed request transferred its canary keyring to the listener" in seed_output
        )
        transfer_skipped = (
            "SKIP: kernel denied KEYCTL_SESSION_TO_PARENT in this test setup" in seed_output
        )
        if not transfer_succeeded and not transfer_skipped:
            if process.poll() is None:
                process.terminate()
            server_output = process.communicate(timeout=3)[0]
            raise RuntimeError(
                f"could not verify the seed request:\n{seed_output}\n{server_output}"
            )

        probe_output = request("probe")
        if "VULNERABLE: canary from the listener's session keyring is visible" in probe_output:
            if process.poll() is None:
                process.terminate()
            server_output = process.communicate(timeout=3)[0]
            raise RuntimeError(
                "a later request inherited the listener's session keyring:\n"
                f"seed output:\n{seed_output}\nprobe output:\n{probe_output}\n"
                f"nsjail output:\n{server_output}"
            )
        if "PASS: canary from the listener's session keyring is not visible" not in probe_output:
            if process.poll() is None:
                process.terminate()
            server_output = process.communicate(timeout=3)[0]
            raise RuntimeError(
                f"cross-request isolation test failed:\n{probe_output}\n{server_output}"
            )

        print(f"PASS: LISTEN mode, allow_keyctl={allow_keyctl}")
        print(seed_output.strip())
        print(probe_output.strip())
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


def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} NSJAIL TEST_BINARY")
    try:
        run_case(sys.argv[1], sys.argv[2], allow_keyctl=False)
        run_case(sys.argv[1], sys.argv[2], allow_keyctl=True)
    except KeyringTestSkipped as skipped:
        print(skipped)


if __name__ == "__main__":
    main()
