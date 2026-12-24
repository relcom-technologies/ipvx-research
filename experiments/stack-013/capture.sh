#!/usr/bin/env bash
# Use an isolated local Docker engine with the pinned test dependencies.
set -euo pipefail
set -C
image=${1:?expected a local image ID}
out=${2:?expected an empty directory for archives}
worker=${3:?expected python or go}
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ && -d "$out" ]] || exit 2
[[ "$worker" == python || "$worker" == go ]] || exit 2
test ! -e "$out/$worker.tar"
args=("$worker")
case "${4:-relay}" in
  relay) [[ $# -le 4 ]] || exit 2; program=experiments/stack-013/wire_lab.py; set -- ;;
  content|navigate|cold)
    if [[ "$4" == navigate || "$4" == cold ]]; then
      [[ $# == 7 ]] || exit 2
      [[ "$5" == page || "$5" == cut || ( "$4" == cold && "$5" == bad ) ]] || exit 2
      [[ "$6" =~ ^[0-9a-f]{32}$ && "$6" != 00000000000000000000000000000000 ]] || exit 2
      [[ "$7" == one.lab/ ]] || exit 2
      args+=("$5" "$6" "$7")
    else
      [[ $# == 4 ]] || exit 2
    fi
    if [[ "$4" == cold ]]; then
      program=experiments/content-003/cold_lab.py
      set -- experiments/content-001/{page_peer.py,page.html} \
             experiments/content-003/{cold_peer.py,cold_lab.py,issuer.py,provision.json}
    else
      program=experiments/content-001/page_lab.py
      set -- experiments/content-001/{page_peer.py,page_lab.py,page.html}
    fi ;;
  *) exit 2 ;;
esac
COPYFILE_DISABLE=1 tar -cf - \
 bcp/__init__.py bcp/build.py bcp/core.py bcp/journal.py bcp/state.py bcp/wire.py \
 runners/bcp02/routes.py experiments/bootstrap-001/bootstrap.py \
 experiments/route-001/select_path.py experiments/stream-001/transfer.py \
 experiments/compact-001/compact.py experiments/name-001/names.py \
 experiments/name-001/vectors.py experiments/name-001/model.py \
 experiments/stack-001/{network,peer,exercise}.py experiments/stack-002/{links,actor,ethernet,record}.py \
 experiments/bootstrap-002/{link_record,boot_links,boot_actor,native_lab}.py \
 experiments/stack-005/{mixed,launch}.py experiments/stack-004/{autonomous,live}.py \
 experiments/stack-006/{duplex,endpoint}.py experiments/stack-007/{window_peer,window}.py \
 experiments/stack-009/{timed_peer,timed}.py experiments/bootstrap-003/local_pins.py \
 experiments/stack-010/{local_peer,local_lab}.py experiments/bootstrap-004/{rotate,store}.py \
 experiments/stack-011/change_peer.py experiments/stack-012/{exercise_relay,gate,relay_fixture}.py \
 experiments/bootstrap-004/generate.py experiments/bootstrap-005/{exercise,port_worker}.py \
 experiments/bootstrap-006/{outbox,recover,recovery_worker}.py experiments/interop-001/kit.py \
 experiments/interop-004/{cases.json,check_port.py} experiments/stack-013/{wire_lab,wire_peer}.py "$@" |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
 --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
 --pids-limit 48 --memory 384m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
 -i "$image" /bin/sh -eu -c '
cd /tmp
tar xf -
program=$1
shift
if timeout 90 /opt/lab/bin/python -I -B "$program" "$@"; then
  rv=0
else
  rv=1
fi
set --
for p in report.json progress.jsonl *.pcap received.html; do
  if test -f "$p"; then set -- "$@" "$p"; fi
done
if test "$#" -gt 0; then tar cf - "$@"; fi
exit "$rv"' lab "$program" "${args[@]}" > "$out/$worker.tar"
