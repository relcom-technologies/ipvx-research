#!/bin/sh
# Run from the repository root with signed propagation records.
set -eu
umask 077
ulimit -c 0
records=${1:?expected a propagation recording directory}
out=${2:?expected a new output directory}
lab=experiments/route-009
mkdir "$out"
out=$(cd "$out" && pwd)
python3 -B -m unittest discover -s "$lab" -p test_updates.py -v
python3 -IB "$lab/updates_kit.py" "$records" "$out/material" > "$out/build.log"
python3 -ISB -m zipfile -e "$out/material/exercise.zip" "$out/task"
(cd "$out/task" && shasum -a 256 -c SHA256SUMS.txt)
export IPVX_UPDATES_DIR="$out/task"
export IPVX_UPDATES_ID="$(awk '/^input / {print $2}' "$out/build.log")"
export IPVX_UPDATES_ANSWER="$out/answer.txt"
test -n "$IPVX_UPDATES_ID"
(
  cd experiments/interop-001/goreceiver
  export GOPROXY=off GOTOOLCHAIN=local GOWORK=off
  go vet -tags stacklab,links9,checked9,updates9 ./...
  go test -tags stacklab,links9,checked9,updates9 -count=1 -run '^TestRouteNineUpdates$' -v .
)
python3 -ISB -m zipfile -e "$out/material/review.zip" "$out/review"
(cd "$out/review" && shasum -a 256 -c SHA256SUMS.txt)
test "$(cat "$out/review/id.txt")" = "$IPVX_UPDATES_ID"
cmp "$out/review/expected.txt" "$out/answer.txt"
first=0becd7a4f6488dec87f4082d1088ae1c07e6b85827a62c80edebb7eaedcbdcb6
(cd "$out" && printf '%s  answer.txt\n' "$first" | shasum -a 256 -c -)
cat "$out/build.log"
