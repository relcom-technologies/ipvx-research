#!/bin/sh
# Build the pinned image, record the model answers here, run the trial in a container without a network.
# Needs a native x86_64 kernel: under emulation the pinned seccomp policy cannot load and the trial says so.
# On the owner's Mac start it only through docker-queue. Usage: linux_trial.sh ANSWERS.json [REPORT.json]
set -eu
cd "$(dirname "$0")/../.."
lab=experiments/bcp02-net-001-l
[ -s "$1" ] || PYTHONPATH=.:$lab python3 -B "$lab/linux_trial.py" --record "$1"
image=$(docker build --platform linux/amd64 --quiet - < "$lab/linux_stand.Dockerfile")
answers=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
COPYFILE_DISABLE=1 tar --no-xattrs -cf - --exclude raw --exclude node_modules --exclude __pycache__ --exclude evidence \
  bcp adapters/__init__.py adapters/bcp02 integration/__init__.py integration/bcp02 lightclient runners/__init__.py \
  runners/bcp02 experiments/bcp02-net-001-l experiments/bcp02-reg-001-lc -C "$(dirname "$answers")" "$(basename "$answers")" |
docker run --pull=never --rm --platform linux/amd64 --network none --name ipvx-net-001-l-trial \
  --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN --cap-add SYS_PTRACE --cap-add SETUID \
  --cap-add SETGID --cap-add SETPCAP --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add KILL \
  --security-opt apparmor=unconfined --pids-limit 64 --memory 900m --cpus 2 -i "$image" /bin/sh -euc '
    mkdir /repo && cd /repo && tar --no-same-owner -xf - && chmod -R a+rX /repo
    mount -o remount,rw /proc/sys
    timeout 120 /opt/trial/bin/python -B experiments/bcp02-net-001-l/barrier_trial.py >&2
    PYTHONPATH=.:experiments/bcp02-net-001-l timeout 600 /opt/trial/bin/python -B \
      experiments/bcp02-net-001-l/linux_trial.py --replay "$1"' trial "$(basename "$answers")" > "${2:-/dev/stdout}"
