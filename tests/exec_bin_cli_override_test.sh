#!/bin/sh
# A command given after `--` must override exec_bin from a config file, while
# an explicit --exec_file/-x on the command line still takes precedence over
# positional argv[0].
set -eu

nsjail_bin=${1:-./nsjail}
if [ ! -x "$nsjail_bin" ]; then
    echo "FAIL: nsjail binary not found at '$nsjail_bin'" >&2
    exit 1
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/nsjail-exec-bin-cli.XXXXXXXX")
cleanup() {
    rm -rf "$T"
}
trap cleanup EXIT HUP INT TERM

cat > "$T/true.cfg" <<'CFG'
mode: ONCE
exec_bin {
    path: "/bin/true"
    arg: "config-arg"
}
CFG

cat > "$T/echo.cfg" <<'CFG'
mode: ONCE
exec_bin {
    path: "/bin/echo"
    arg: "config-ok"
}
CFG

# Positional command replaces the configured exec_bin path.
out=$("$nsjail_bin" -q -Mo --chroot / --disable_proc --config "$T/true.cfg" -- \
    /bin/echo cli-ok 2>"$T/err") || {
    echo "FAIL: nsjail failed to launch positional command" >&2
    cat "$T/err" >&2
    exit 1
}
if [ "$out" != "cli-ok" ]; then
    echo "FAIL: positional command did not replace config exec_bin path (got '$out')" >&2
    cat "$T/err" >&2
    exit 1
fi

# Explicit --exec_file still wins over positional argv[0].
out=$("$nsjail_bin" -q -Mo --chroot / --disable_proc --config "$T/true.cfg" \
    --exec_file /bin/true -- /bin/echo cli-ok 2>"$T/err2") || {
    echo "FAIL: nsjail failed with explicit --exec_file" >&2
    cat "$T/err2" >&2
    exit 1
}
if [ -n "$out" ]; then
    echo "FAIL: --exec_file did not take precedence over positional argv[0] (got '$out')" >&2
    cat "$T/err2" >&2
    exit 1
fi

# Without a positional command, the configured exec_bin is still used.
out=$("$nsjail_bin" -q -Mo --chroot / --disable_proc --config "$T/echo.cfg" 2>"$T/err3") || {
    echo "FAIL: nsjail failed with config-only exec_bin" >&2
    cat "$T/err3" >&2
    exit 1
}
if [ "$out" != "config-ok" ]; then
    echo "FAIL: config exec_bin was not used (got '$out')" >&2
    cat "$T/err3" >&2
    exit 1
fi

echo "exec_bin_cli_override_test: PASS"
