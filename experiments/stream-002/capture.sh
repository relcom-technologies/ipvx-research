#!/usr/bin/env bash
# Use a fresh private output directory containing only the cross-built worker.
set -euo pipefail
set -C
[[ $# == 4 || $# == 5 || $# == 6 ]] || exit 2
image=$1
out=$2
who=$3
size=$4
mode=${5:-}
extra=()
variant=""
case "$mode" in
  "") ;;
  prefix1|prefix4|prefix7|ack|final) extra=(experiments/stream-003/endpoint.py) ;;
  *) exit 2 ;;
esac
if [[ $# == 6 ]]; then
  [[ "$6" == --ixo3 && ( "$mode" == prefix7 || "$mode" == final ) ]] || exit 2
  [[ "$mode" != final || "$size" == 40961 ]] || exit 2
  variant=--ixo3
  extra+=(experiments/stream-006/{opening,exchange}.py experiments/stream-007/{objects,native}.py)
fi
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ && -d "$out" && -f "$out/worker" && ! -L "$out/worker" ]] || exit 2
case "$who" in
  1) label=a ;;
  2) label=b ;;
  *) exit 2 ;;
esac
[[ "$size" == 40961 || "$size" == 1000000000 ]] || exit 2
archive="$out/$label-$size${mode:+-$mode}${variant:+-ixo3}.tar"
[[ ! -e "$archive" && ! -L "$archive" ]] || exit 2
COPYFILE_DISABLE=1 tar -cf - \
 bcp/{__init__,build,core,journal,state,wire}.py runners/bcp02/routes.py \
 experiments/route-001/select_path.py experiments/route-003/{topology,mesh,fabric}.py \
 experiments/stream-002/{drive,control,layout}.py ${extra[@]+"${extra[@]}"} -C "$out" worker |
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
if test -z "$4"; then set -- "$1" "$2" "$3"; fi
timeout 220 /opt/lab/bin/python -I -B experiments/stream-002/drive.py "$@" || rv=$?
set --
for p in report.json run.json control.json control.pcap transfer.pcap node-*.json; do
  if test -f "$p"; then set -- "$@" "$p"; fi
done
if test "$#" -gt 0; then tar cf - "$@"; fi
exit "$rv"' lab "$who" "$size" "$mode" "$variant" > "$archive"
