#!/usr/bin/env bash
# Build the trusted emulator images. These are not board firmware.
set -euo pipefail
test "$#" = 2 || { echo "usage: portable_cpu_build.sh SIGNED_TASK NEW_DIRECTORY" >&2; exit 2; }
lab=$(cd "$(dirname "$0")" && pwd -P)
zig=${ZIG:-zig}
test "$("$zig" version)" = 0.14.1 || { echo 'expected Zig 0.14.1' >&2; exit 2; }
mkdir -m 700 "$2"
out=$(cd "$2" && pwd -P)
python3 -ISB "$lab/portable_policy.py" "$1" > "$out/portable_policy.inc"
build() {
  "$zig" build-exe -target "$2" -mcpu="$3" -O ReleaseSafe -fsingle-threaded \
    -fentry=area -fno-strip -T "$lab/portable.ld" -I "$out" \
    -cflags -std=c99 -Wall -Wextra -Werror -pedantic -ffreestanding -- \
    "$lab/portable.c" "$lab/evidence.c" "$lab/link.c" "$lab/attempt.c" \
    "$lab/../wire-001/ipvx.c" "$lab/portable.zig" -femit-bin="$out/$1.elf"
}
build armv7m-none-eabi thumb-freestanding-eabi cortex_m3
build riscv32-none-elf riscv32-freestanding-none generic_rv32+m+a+c
build aarch64-none-elf aarch64-freestanding-none cortex_a53
