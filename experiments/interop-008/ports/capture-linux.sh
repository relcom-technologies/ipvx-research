#!/usr/bin/env bash
# A private, disposable Linux lab. No host paths or external network.
set -euo pipefail
set -C
[[ ( $# == 2 || $# == 3 ) && "$1" =~ ^sha256:[0-9a-f]{64}$ && -d "$2" ]] || exit 2
image=$1
out=$2
mode=${3-boundary}
[[ "$mode" == boundary || "$mode" == outage || "$mode" == clock ]] || exit 2
for file in peer relay.so; do
  [[ -f "$out/$file" && ! -L "$out/$file" ]] || exit 2
done
[[ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")" == linux/arm64 ]] || exit 2
umask 077
COPYFILE_DISABLE=1 tar -cf - \
 bcp/{__init__,build,core,journal,state,wire}.py runners/bcp02/routes.py \
 experiments/route-001/select_path.py experiments/route-003/{topology,mesh,fabric}.py \
 experiments/stream-003/endpoint.py experiments/interop-007/binding.py \
 experiments/interop-008/ports/{linux_driver,fixture,exercise,peer,transit,check_frames}.py \
 experiments/interop-008/ports/{outage,outage_relay,check_links,check_outage}.py \
 experiments/interop-008/ports/{clock_trial,check_clock}.py \
 -C "$out" peer relay.so |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
 --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
 --pids-limit 192 --memory 1g --cpus 4 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=80m \
 --tmpfs /opt/stream:rw,exec,nosuid,nodev,size=16m \
 -i "$image" /bin/sh -eu -c '
cd /tmp
umask 077
tar xf -
cp peer relay.so /opt/stream/
chmod 500 /opt/stream/peer /opt/stream/relay.so
rv=0
timeout -k 2 100 /opt/lab/bin/python -I -B experiments/interop-008/ports/linux_driver.py "$1" >&2 || rv=$?
if test -d output; then
  cd output
  set --
  for p in attempts.jsonl links.json results.json *.pcap *.partial; do
    if test -f "$p"; then set -- "$@" "$p"; fi
  done
  if test "$#" -gt 0; then tar cf - "$@"; fi
fi
exit "$rv"' lab "$mode" > "$out/transfer.tar"
