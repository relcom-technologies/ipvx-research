#!/usr/bin/env bash
# Use a fresh private output directory containing only the cross-built worker.
set -euo pipefail
set -C
[[ $# == 6 || $# == 7 ]] || exit 2
image=$1
out=$2
who=$3
active=$4
hold=$5
mode=$6
loss=${7:-}
extra=()
variant=""
if [[ "$loss" == --ixo3 ]]; then
  variant=ixo3
  extra=(experiments/stream-006/{opening,exchange}.py experiments/stream-007/{objects,native}.py
         experiments/stream-009/revision.py experiments/stream-010/{matrix,controller}.py)
elif [[ $# == 7 ]]; then
  [[ "$loss" == one || "$loss" == both ]] || exit 2
  extra=(experiments/stream-005/sequence.py)
  variant=$loss
fi
[[ "$active" == 0 || "$active" == 1 ]] || exit 2
[[ "$hold" == data || "$hold" == ack ]] || exit 2
[[ "$mode" == keep || "$mode" == data || "$mode" == ack ]] || exit 2
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ && -d "$out" && -f "$out/worker" && ! -L "$out/worker" ]] || exit 2
case "$who" in
  1) label=a ;;
  2) label=b ;;
  *) exit 2 ;;
esac
archive="$out/$label-$active-$hold-$mode${variant:+-$variant}.tar"
[[ ! -e "$archive" && ! -L "$archive" ]] || exit 2
COPYFILE_DISABLE=1 tar -cf - \
 bcp/{__init__,build,core,journal,state,wire}.py runners/bcp02/routes.py \
 experiments/route-001/select_path.py experiments/route-003/{topology,mesh,fabric,capture_reader}.py \
 experiments/stream-002/{drive,control,layout}.py experiments/stream-003/endpoint.py \
 experiments/stream-004/{schedule,policy,peer,run}.py ${extra[@]+"${extra[@]}"} -C "$out" worker |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
 --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
 --pids-limit 192 --memory 512m --cpus 4 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=80m \
 --tmpfs /opt/stream:rw,exec,nosuid,nodev,size=16m \
 -i "$image" /bin/sh -eu -c '
cd /tmp
umask 077
tar xf -
cp worker /opt/stream/worker
chmod 500 /opt/stream/worker
rv=0
timeout 75 /opt/lab/bin/python -I -B experiments/stream-004/run.py "$@" || rv=$?
set --
for p in report.json run.json control.json control.pcap transfer.pcap node-*.json; do
  if test -f "$p"; then set -- "$@" "$p"; fi
done
if test "$#" -gt 0; then tar cf - "$@"; fi
exit "$rv"' lab "$who" "$active" "$hold" "$mode" ${loss:+"$loss"} > "$archive"
