#!/usr/bin/env bash
# Run from the checkout root. A failed trial keeps the files recovered by the supervisor.
set -euo pipefail
set -C
umask 077
[[ $# == 4 ]] || exit 2
image=$1
out=$2
mode=$3
node=$4
[[ "$node" == 7 || "$node" == 13 ]] || exit 2
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ && -d "$out" && ! -L "$out" ]] || exit 2
[[ "$mode" =~ ^(single|passive|cross)-(challenge|confirm)-(pending|installed)$ ]] || exit 2
archive="$out/$mode.tar"
[[ ! -e "$archive" && ! -L "$archive" ]] || exit 2
[[ "$(docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$image")" == "$image linux/arm64" ]] || exit 2

COPYFILE_DISABLE=1 tar -cf - \
 bcp/{__init__,build,core,journal,state,wire}.py runners/bcp02/routes.py \
 experiments/route-001/select_path.py experiments/route-003/{topology,mesh,fabric}.py \
 experiments/route-005/{profile5,worker,run}.py \
 experiments/route-006/{profile6,node6,supervisor6}.py \
 experiments/route-007/{profile7,node7}.py \
 experiments/route-008/{profile8,node8}.py \
 experiments/route-009/{attempts,node9,ethernet,mixed_ethernet}.py |
docker run --platform linux/arm64 --pull=never --rm \
 --network none --read-only --cap-drop=ALL --cap-add=NET_ADMIN --cap-add=NET_RAW \
 --security-opt no-new-privileges --pids-limit 192 --memory 2560m --cpus 4 \
 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m -i "$image" /bin/sh -eu -c '
cd /tmp
umask 077
tar xf -
rv=0
timeout -k 2 88 /opt/lab/bin/python -I -B experiments/route-009/mixed_ethernet.py "$1" "$2" >&2 || rv=$?
set --
for p in report.json bootstrap.json frames.pcap node-*.json partial.bin; do
  if test -f "$p" && ! test -L "$p"; then set -- "$@" "$p"; fi
done
if test "$#" -gt 0; then
  tar cf ethernet.tar "$@"
  set -- ethernet.tar
  for p in go-0.json go-1.json; do
    if test -f "$p" && ! test -L "$p"; then set -- "$@" "$p"; fi
  done
  tar cf - "$@"
fi
exit "$rv"' lab "$mode" "$node" > "$archive"
