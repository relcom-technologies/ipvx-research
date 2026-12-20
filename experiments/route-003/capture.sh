#!/usr/bin/env bash
# Run from the checkout root with a local Docker engine and a fresh output directory.
set -euo pipefail
set -C
image=${1:?expected a local image ID}
out=${2:?expected an output directory}
source_id=${3:?expected source 1 or 2}
[[ $# == 3 && "$image" =~ ^sha256:[0-9a-f]{64}$ && -d "$out" ]] || exit 2
case "$source_id" in
  1) trial=a ;;
  2) trial=b ;;
  *) exit 2 ;;
esac
test ! -e "$out/$trial.tar"
COPYFILE_DISABLE=1 tar -cf - \
 bcp/{__init__,build,core,journal,state,wire}.py runners/bcp02/routes.py \
 experiments/route-001/select_path.py experiments/route-003/{topology,mesh,fabric}.py |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
 --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
 --pids-limit 48 --memory 384m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
 -i "$image" /bin/sh -eu -c '
cd /tmp
tar xf -
rv=0
timeout 120 /opt/lab/bin/python -I -B experiments/route-003/fabric.py "$1" || rv=$?
set --
for p in report.json decisions.json transfer.pcap; do
  if test -f "$p"; then set -- "$@" "$p"; fi
done
if test "$#" -gt 0; then tar cf - "$@"; fi
exit "$rv"' lab "$source_id" > "$out/$trial.tar"
