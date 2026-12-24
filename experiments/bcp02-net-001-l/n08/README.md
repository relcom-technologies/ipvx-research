# N08 local Linux rehearsal

On 2026-12-18 a disposable Linux container exercised the [NET-001-L](../README.md)
reader against public fixture data. The [JSON output](result.json) is the
original stdout. The [manifest](manifest.json) identifies the files, image
and exact source revision. This test contacted no live chain or BCP stand.

## Test design

The container runs with no external network, no host mounts, a read-only
root and only NET_ADMIN in its private network namespace. The
[lab program](../n08_lab.py) refuses existing nftables rules, external routes,
non-loopback addresses and active non-loopback links. The lab has no
configurable targets. Do not copy it onto a host or the BCP VM.

- Two plain TCP fixtures on IPv4 and IPv6 loopback represent upstream
  dependencies. The local HTTP control endpoint remains reachable. The
  project's LightAdapter talks to a synthetic JSON-RPC server through its
  regular loopback transport. During the required code read the server
  either contacts both peers or returns the cached fixture. There is no
  Helios binary, TLS handshake, proof of consensus or real upstream here.
- One atomic nftables batch adds a separate output table limited to the
  two local test ports. The rules drop matching packets on existing
  streams as well as new connections. The set elements expire after 12 s.
  Cleanup removes only the owned table, checks the baseline and then
  exercises both peers. Rule counters include TCP retransmissions.
- The second fixture deliberately returns cached data. A successful first
  read under the block remains inconclusive. The test makes no retry.
- A separate child commits the batch with a 3 s set lifetime and kills
  itself. The observer checks actual loss, checks recovery with the table
  still installed, then removes the inert table and checks the baseline.

## Recorded outcomes

| Fixture | First read | Observations |
|---|---|---|
| Upstream required | STATE_UNAVAILABLE | Both counters rose from 4 to 5. At simulated header ages 1800 and 1801 seconds the reader returned STATE_UNAVAILABLE and STATE_STALE. |
| Cached response | AVAILABLE | Both counters stayed at 4 during the read. The result was INCONCLUSIVE. |
| Installer killed | No reader attempt | Both peers were reachable at the check 3835 ms after starting the child, before cleanup. This is an upper observation bound. |

All three ended with an empty ruleset and two reachable peers. Kernel
timeouts and connections ran on a real Linux clock. Only the header age
advance used a logical clock. The killed child test covers installer loss,
not a whole-machine crash. The results cannot establish HTTPS isolation,
actual Helios cache behaviour, timestamps on the stand, or zero BCP frames
and replacement IDs in a real outage. The live test still needs these.

## Local reproduction

Use a disposable local Docker engine with nftables support and the indicated
revision. Building downloads dependencies. The lab itself runs offline.
The base image is pinned. Distribution packages can change between builds.
The invocation below starts in the repository root and transfers only
the fixture and its selected sources through stdin. CI checks the stored
record without requesting any network capability. This command uses
the current reader. For the archived source revision in the manifest,
omit `"$lab/freshness.py"` and `experiments/bcp02-reg-001-lc/protocol.json`.
The current reader uses the latter to distinguish the local fixture from
the pinned deployment. The archived run predates both checks.

```sh
lab=experiments/bcp02-net-001-l
image=$(docker build --quiet - < "$lab/n08.Dockerfile")
COPYFILE_DISABLE=1 tar -cf - \
  bcp/__init__.py bcp/state.py bcp/wire.py "$lab/freshness.py" \
  adapters/bcp02/binding.py adapters/bcp02/codec.py adapters/bcp02/reader.py \
  adapters/bcp02/rpc.py adapters/bcp02/store.py adapters/bcp02/tests/fixtures.py \
  adapters/bcp02/tests/contract-reads.json lightclient/bcp02/light.py \
  experiments/bcp02-reg-001-lc/protocol.json \
  lightclient/bcp02/tests/test_light.py "$lab/reader.py" "$lab/snapshots.py" "$lab/n08_lab.py" |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
  --cap-add=NET_ADMIN --security-opt no-new-privileges --pids-limit 24 \
  --memory 96m --cpus .5 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m -i \
  "$image" /bin/sh -eu -c 'cd /tmp; tar xf -; PYTHONPATH=/tmp timeout 35 /opt/lab/bin/python -B experiments/bcp02-net-001-l/n08_lab.py'
```

Counter values and elapsed time vary. A new measurement needs its own
record. The original source and result hashes must stay paired.
