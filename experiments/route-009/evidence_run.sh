#!/usr/bin/env bash
# Run from the repository root or the unpacked example. Use a fresh workspace.
set -euo pipefail
out=${1:?expected a workspace with task/ holding the signed exercise}
lab=experiments/route-009
src="$lab/evidence_host.c $lab/evidence.c $lab/link.c $lab/attempt.c $lab/../wire-001/ipvx.c"
flags="-std=c99 -O2 -Wall -Wextra -Werror -pedantic"
cc $flags $src $(pkg-config --cflags --libs libcrypto) -o "$out/observer"
cc $flags -DIPVX_EVIDENCE_TEST $src "$lab/test_evidence.c" $(pkg-config --cflags --libs libcrypto) -o "$out/controls"
cc $flags -DIPVX_EVIDENCE_PAIRS $src $(pkg-config --cflags --libs libcrypto) -o "$out/pairs"
python3 -ISB "$lab/evidence_fixture.py" "$out/task" > "$out/events.bin"
"$out/controls" < "$out/events.bin"
"$out/observer" < "$out/events.bin" > "$out/c.bin" 2> "$out/host.json" || { cat "$out/host.json"; exit 1; }
cat "$out/host.json"
"$out/pairs" < "$out/events.bin" > "$out/retry.bin" 2> "$out/pairs.jsonl" || { cat "$out/pairs.jsonl"; exit 1; }
cat "$out/pairs.jsonl"
cmp "$out/retry.bin" "$out/c.bin"
tail -1 "$out/pairs.jsonl" | cmp - "$out/host.json"
python3 -ISB "$lab/evidence_failures.py" "$out"
