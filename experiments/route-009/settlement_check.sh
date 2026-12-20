#!/bin/sh
# Run from the repository root with the BCP environment already installed.
set -eu
umask 077
ulimit -c 0
effective=${1:?expected effective.json from the local EVM}
out=${2:?expected a new output directory}
lab=experiments/route-009
mkdir "$out"
python3 -B -m unittest discover -s "$lab" -p test_settlement.py -v
python3 -IB "$lab/settlement_kit.py" "$out/material"
for part in exercise review reader; do
  python3 -ISB -m zipfile -e "$out/material/$part.zip" "$out/$part"
  (cd "$out/$part" && shasum -a 256 -c SHA256SUMS.txt)
done
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic "$lab/settlement.c" -o "$out/client"
"$out/client" < "$out/exercise/events.txt" > "$out/client.txt"
cmp "$out/client.txt" "$out/review/expected.txt"
python3 -IB "$lab/settlement_run.py" "$effective" "$out/records" > "$out/run.log" 2>&1 || {
  tail -20 "$out/run.log"
  exit 1
}
cmp "$out/exercise/events.txt" "$out/records/events.txt"
cmp "$out/client.txt" "$out/records/answer.txt"
python3 -IB "$out/reader/$lab/settlement_review.py" "$out/records"
python3 -IB "$lab/settlement_controls.py" "$out/records"
