#!/usr/bin/env bash
# Build the ARM64 lab module with an existing local compiler image.
set -euo pipefail
set -C
[[ $# == 2 && "$1" =~ ^sha256:[0-9a-f]{64}$ && -d "$2" ]] || exit 2
[[ ! -e "$2/relay.so" && ! -L "$2/relay.so" ]] || exit 2
COPYFILE_DISABLE=1 tar -cf - -C experiments/interop-007 relay.c relay.h |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
 --security-opt no-new-privileges --pids-limit 32 --memory 128m --cpus 1 \
 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m -i "$1" /bin/sh -eu -c '
cd /tmp
tar xf -
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic -fPIC -shared relay.c -lcrypto -o relay.so
cat relay.so' >"$2/relay.so"
