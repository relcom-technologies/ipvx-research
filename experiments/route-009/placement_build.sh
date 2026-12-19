#!/usr/bin/env bash
# One offline image for all two-port transit positions. Keep the port-v1 build intact.
set -euo pipefail
test "$#" = 2 || { echo "usage: placement_build.sh SIGNED_TASK NEW_DIRECTORY" >&2; exit 2; }
lab=$(cd "$(dirname "$0")" && pwd -P)
zig=${ZIG:-zig}
test "$("$zig" version)" = 0.14.1 || { echo 'expected Zig 0.14.1' >&2; exit 2; }
mkdir -m 700 "$2"
out=$(cd "$2" && pwd -P)
python3 -ISB "$lab/portable_policy.py" "$1" > "$out/portable_policy.inc"
python3 -ISB "$lab/placement_source.py" "$1" > "$out/placement.c"
"$zig" build-exe -target wasm32-freestanding -O ReleaseSafe -fno-entry -fstrip \
  --stack 131072 --initial-memory=262144 --max-memory=262144 --export-memory \
  --export=active_area --export=boot --export=step --export=attr \
  -I "$out" -I "$lab" -cflags -std=c99 -Wall -Wextra -Werror -pedantic -ffreestanding -- \
  "$out/placement.c" "$lab/active_frames.c" "$lab/link.c" "$lab/attempt.c" \
  "$lab/../wire-001/ipvx.c" "$lab/active.zig" -femit-bin="$out/router.wasm"
