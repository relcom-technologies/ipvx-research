#!/usr/bin/env bash
# Use a fresh private output directory containing only worker and relay.so.
set -euo pipefail
set -C
[[ $# == 5 ]] || exit 2
image=$1
out=$2
who=$3
size=$4
mode=$5
case "$mode" in
  prefix1|prefix4|prefix7|ack|final) ;;
  *) exit 2 ;;
esac
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ && -d "$out" && -f "$out/worker" && ! -L "$out/worker" ]] || exit 2
[[ -f "$out/relay.so" && ! -L "$out/relay.so" ]] || exit 2
case "$who" in
  1) label=a ;;
  2) label=b ;;
  *) exit 2 ;;
esac
[[ "$size" == 40961 || "$size" == 1000000000 ]] || exit 2
archive="$out/$label-$size${mode:+-$mode}.tar"
[[ ! -e "$archive" && ! -L "$archive" ]] || exit 2
COPYFILE_DISABLE=1 tar -cf - \
 bcp/{__init__,build,core,journal,state,wire}.py runners/bcp02/routes.py \
 experiments/route-001/select_path.py experiments/route-003/{topology,mesh,fabric}.py \
 experiments/stream-002/{drive,control,layout}.py experiments/stream-003/endpoint.py \
 experiments/interop-007/{binding,host}.py -C "$out" worker relay.so |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
 --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
 --pids-limit 192 --memory 2560m --cpus 4 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=1380m \
 --tmpfs /opt/stream:rw,exec,nosuid,nodev,size=16m \
 -i "$image" /bin/sh -eu -c '
cd /tmp
umask 077
tar xf -
cp worker /opt/stream/worker
cp relay.so /opt/stream/relay.so
chmod 500 /opt/stream/worker /opt/stream/relay.so
rv=0
timeout 220 /opt/lab/bin/python -I -B experiments/stream-002/drive.py "$1" "$2" "$3" --transit || rv=$?
set --
for p in report.json run.json control.json control.pcap transfer.pcap node-*.json; do
  if test -f "$p"; then set -- "$@" "$p"; fi
done
if test "$#" -gt 0; then tar cf - "$@"; fi
exit "$rv"' lab "$who" "$size" "$mode" > "$archive"
