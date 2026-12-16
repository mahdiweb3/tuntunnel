#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
exec unshare -nmpf --mount-proc --propagation private sh -ec '
mount -t tmpfs tmpfs /run
mkdir -p /run/netns
exec python3 tests/private_matrix.py "$@"
' sh "$@"
