#!/bin/sh
# Wrapper for tty_detach_test.py: needs root for nsjail's namespace setup.
set -eu

nsjail_bin=${1:-./nsjail}
if [ "$(id -u)" -ne 0 ]; then
    echo "SKIP: needs root for namespace setup"
    exit 77
fi

python3 "$(dirname "$0")/tty_detach_test.py" "$nsjail_bin"
