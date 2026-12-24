#!/usr/bin/env bash
# Run only against a local, disposable lab Docker engine.
set -euo pipefail
set -C
image=${1:?expected a local image ID}
out=${2:?expected an empty directory for archives}
label=${3:?expected a trial name}
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ && -d "$out" ]]
case "$label" in
  a-r-carrier-8193|b-s-silent-8193|a-s-silent-8193|b-r-carrier-8193|a-r-carrier-1000000|b-s-silent-1000000)
    IFS=- read -r src relay fault size <<< "$label"
    set -- "$src" "$relay" "$fault" "$size" ;;
  *) exit 2 ;;
esac
test ! -e "$out/$label.tar"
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
 experiments/stack-011/{change_peer,change_lab}.py |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
 --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
 --pids-limit 48 --memory 384m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
 -i "$image" /bin/sh -eu -c 'cd /tmp; tar xf -; if timeout 90 /opt/lab/bin/python -I -B experiments/stack-011/change_lab.py "$@" > report.json; then rv=0; else rv=1; fi; set --; for capture in report.json transfer.pcap boot.pcap local.bin policy.bin; do if test -f "$capture"; then set -- "$@" "$capture"; fi; done; tar cf - "$@"; exit "$rv"' lab "$@" > "$out/$label.tar"
