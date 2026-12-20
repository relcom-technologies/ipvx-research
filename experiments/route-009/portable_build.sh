#!/usr/bin/env bash
# Build from trusted sources in a new directory. No dependency fetch.
set -euo pipefail
test "$#" = 2 || { echo "usage: portable_build.sh SIGNED_TASK NEW_DIRECTORY" >&2; exit 2; }
lab=$(cd "$(dirname "$0")" && pwd -P)
zig=${ZIG:-zig}
test "$("$zig" version)" = 0.14.1 || { echo 'expected Zig 0.14.1' >&2; exit 2; }
mkdir -m 700 "$2"
out=$(cd "$2" && pwd -P)
python3 -ISB "$lab/portable_policy.py" "$1" > "$out/portable_policy.inc"
"$zig" build-exe -target wasm32-freestanding -O ReleaseSafe -fno-entry -fstrip \
  --stack 131072 --initial-memory=262144 --max-memory=262144 --export-memory \
  --export=area --export=measure --export=provision --export=reset --export=process_record \
  -I "$out" -cflags -std=c99 -Wall -Wextra -Werror -pedantic -ffreestanding -- \
  "$lab/portable.c" "$lab/evidence.c" "$lab/link.c" "$lab/attempt.c" \
  "$lab/../wire-001/ipvx.c" "$lab/portable.zig" -femit-bin="$out/observer.wasm"
