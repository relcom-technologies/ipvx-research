#!/usr/bin/env bash
# Use a fresh private output directory containing only the cross-built worker.
set -euo pipefail
set -C
[[ $# == 5 ]] || exit 2
image=$1
out=$2
who=$3
size=$4
mode=$5
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ && -d "$out" && -f "$out/worker" && ! -L "$out/worker" ]] || exit 2
[[ "$who" == 1 || "$who" == 2 ]] || exit 2
[[ "$size" == 706561 || "$size" == 1000000000 ]] || exit 2
case "$mode" in
  control|prefix7|ackgroup) ;;
  *) exit 2 ;;
esac
archive="$out/$who-$size-$mode.tar.xz"
[[ ! -e "$archive" && ! -L "$archive" ]] || exit 2
[[ "$(docker image inspect --format '{{.Id}} {{.Architecture}}' "$image")" == "$image arm64" ]] || exit 2
python3 -I -S -B -c '
from hashlib import file_digest
import sys
with open(sys.argv[1], "rb") as f:
    if file_digest(f, "sha256").hexdigest() != "67198b22924616ca36745707069bc9225d3f48f88e20bbfcb644dd00147b21b1":
        sys.exit("unexpected Linux ARM64 worker")' "$out/worker"
COPYFILE_DISABLE=1 tar -cf - \
 bcp/{__init__,build,core,journal,state,wire}.py runners/bcp02/routes.py \
 experiments/route-001/select_path.py experiments/route-003/{topology,mesh,fabric}.py \
 experiments/stream-002/{drive,control,layout}.py experiments/stream-003/endpoint.py \
 experiments/stream-006/{opening,exchange}.py experiments/stream-007/{objects,native}.py \
 experiments/route-005/{profile5,worker}.py experiments/stream-020/peer20.py \
 experiments/stream-021/{open21,refresh21,participant21,peer21,run21}.py \
 experiments/stream-022/{run22,participant22}.py -C "$out" worker |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
 --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
 --pids-limit 192 --memory 2560m --cpus 4 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=1380m \
 --tmpfs /opt/stream:rw,exec,nosuid,nodev,size=16m \
 -i "$image" /bin/sh -eu -c '
cd /tmp
umask 077
tar xf -
cp worker /opt/stream/worker
chmod 500 /opt/stream/worker
rv=0
timeout 220 /opt/lab/bin/python -I -B experiments/stream-022/run22.py "$@" || rv=$?
set --
for p in report.json run.json control.json control.pcap node-*.json bcp-*.json; do
  if test -f "$p"; then set -- "$@" "$p"; fi
done
if test "$#" -gt 0; then tar cf - "$@"; fi
exit "$rv"' lab "$who" "$size" "$mode" |
python3 -I -S -B -c '
import lzma, sys, shutil
with lzma.LZMAFile(sys.stdout.buffer, "wb", preset=6) as out:
    shutil.copyfileobj(sys.stdin.buffer, out)' > "$archive"
