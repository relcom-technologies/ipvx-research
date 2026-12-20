# Trusted operator's fixture for the Ethernet worker

Use this source package only after freezing a worker built from your own
reviewed source. The separate exercise defines the worker interface.
The reviewer needs only data. Never load a third party's binary or
unreviewed code into this harness. Use a disposable Linux ARM64 lab with
Docker, no unrelated workloads, sufficient free storage and no secrets.
The trusted supervisor needs NET_ADMIN and NET_RAW only inside its private
network namespace. The worker starts after capabilities are dropped.
No live interface, host directory, external network or registry is exposed
to a trial. Keep a log outside the recording tree.

## Prepare a local image

Run the following in Bash from the extracted lab directory. Set WORKER
to your locally reviewed, self-contained Linux ARM64 executable. Use a
fresh directory for every build. The Dockerfile pins the Alpine image.
Package acquisition during the build can require access to Alpine and
Python package repositories. Record the toolchain, dependencies, worker
digest, resulting image ID and available space. This procedure does not
guarantee identical builds on different hosts.

```bash
set -euo pipefail
umask 077
out=$(mktemp -d)
mkdir "$out/build"
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/{ipvx.c,ipvx.h,capture.c} bcp/requirements.lock |
  tar xf - -C "$out/build"
cp experiments/stack-002/ethernet.Dockerfile "$out/build/Dockerfile"
printf '\nCOPY nine /opt/lab/bin/nine\n' >> "$out/build/Dockerfile"
test -f "$WORKER" && test -x "$WORKER" && test ! -L "$WORKER" || exit 2
cp "$WORKER" "$out/build/nine"
chmod 0555 "$out/build/nine"
shasum -a 256 "$out/build/nine" | cut -d" " -f1 > "$out/executable.sha256"
docker build --platform linux/arm64 --quiet "$out/build" > "$out/image.txt"
image=$(cat "$out/image.txt")
cat "$out/image.txt" "$out/executable.sha256"
```

## Capture

Continue in the same shell. Preserve the first failure and its diagnostics
privately. Record a revised hypothesis before repeating a trial. Do not
change timers, limits or checks to make the same worker pass. Keep
incomplete evidence outside any complete series.

```bash
mkdir "$out/recordings" "$out/recordings/go7" "$out/recordings/go13"
for n in 7 13; do
  for mode in single passive cross; do
    for kind in challenge confirm; do
      for phase in pending installed; do
        case_name="$mode-$kind-$phase"
        df -k "$out" >> "$out/space.log"
        bash experiments/route-009/mixed-capture.sh "$image" \
          "$out/recordings/go$n" "$case_name" "$n" 2> "$out/$n-$case_name.log"
      done
    done
  done
done
```

Use the separate reviewer to verify all 24 recordings against the recorded
executable digest. Review public evidence locally before sharing it. Pass
only the data files, hashes and a sanitized description of the environment,
source revision and outcomes. Do not distribute private files or raw
diagnostics. The lab has no automatic upload step.
