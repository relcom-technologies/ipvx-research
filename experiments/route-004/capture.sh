#!/usr/bin/env bash
# Run from the checkout root with a local image and a fresh output directory.
set -euo pipefail
set -C
[[ $# == 4 ]] || exit 2
image=$1
out=$2
source_id=$3
mode=$4
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ && -d "$out" ]] || exit 2
case "$source_id" in
  1) trial=a ;;
  2) trial=b ;;
  *) exit 2 ;;
esac
[[ "$mode" == data || "$mode" == receipt ]] || exit 2
archive="$out/$trial-$mode.tar"
[[ ! -e "$archive" && ! -L "$archive" ]] || exit 2
COPYFILE_DISABLE=1 tar -cf - \
 bcp/{__init__,build,core,journal,state,wire}.py runners/bcp02/routes.py \
 experiments/route-001/select_path.py experiments/route-003/{topology,mesh,fabric}.py \
 experiments/route-004/{silent,supervise,retry}.py |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
 --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
 --pids-limit 48 --memory 384m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
 -i "$image" /bin/sh -eu -c '
cd /tmp
tar xf -
rv=0
timeout 120 /opt/lab/bin/python -I -B experiments/route-004/supervise.py "$1" "$2" || rv=$?
set --
for p in report.json decisions.json transfer.pcap; do
  if test -f "$p"; then set -- "$@" "$p"; fi
done
if test "$#" -gt 0; then tar cf - "$@"; fi
exit "$rv"' lab "$source_id" "$mode" > "$archive"
