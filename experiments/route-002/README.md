# ROUTE-002 · Local route expiry and an outstanding window

Offline experiment extending [ROUTE-001](../route-001/README.md) and
[STACK-004](../stack-004/README.md). The general test is whether a relay
can authorize a window that was **already sent** when a new signed
registry checkpoint arrived. Recheck each frame with the original packet
checkpoint C and most recent authenticated L. A valid signature alone is
insufficient. There is no new wire format or change to the pinned BCP code.

## Plan

Use one fresh isolated container per sender A or B and mode below, for six
trials. Use the same enrollment, two routes, dual data and issuer captures,
test signatures, synthetic genesis time and one operator as STACK-004.
The test supervisor closes all command inputs after activation. Actors run
on the same real monotonic clock. For this test both relays stay up.

Send 8,193 bytes (byte i equals i modulo 251) at a deliberate pace.
Schedule a batch every 650 ms. Require the previous batch to be complete. Use
absolute deadlines from activation, allowing 150 ms for scheduling.
Require STREAM-001 growth from one to eight chunks per batch. Do not retry
a missing receipt in this particular test. Its one-second deadline stops
the trial. Require zero interface drops.

- **renew** — Each endpoint advertises to both relays every 1,700 ms,
  with four rounds and a separate fresh nonce per link. Both relays check
  and extend each signed suffix. Require all 65 deliveries and 65 receipts.
- **expire** — Omit all refresh rounds. The initially signed routes have
  a 30 s signature lifetime but a 5 s local cache lifetime. Require a local
  NO_AUTHORIZED_ROUTE on the ninth batch, at 5,200 ms, despite a healthy
  carrier, live session and active connection. Require 36 delivered chunks and a 4,608-byte
  signed prefix at that point.
- **withdraw** — Use fresh announcements. Update the signed state to
  withdraw the forward connection before the queued window is processed.
  No held DATA may be forwarded. The sender must also reject the next
  path selection on the new state.

### Signed state transition

In each trial relay R holds the eighth batch in a bounded queue of
eight untrusted Ethernet frames. No receive decision is made on those
bytes before validating the new state. The issuer sends height 2 over
the dedicated links to S, destination, source and finally R. The source
must still have eight requests outstanding and a 3,584-byte confirmed
prefix at installation. The same registry is reaffirmed for renew and
expire. Withdrawal requires eight POLICY_DENIED results at R and a final
3,584-byte signed prefix at the receiver. The other modes must forward
all eight pending DATA. The whole update and queue processing at R must
take less than one second from the queue filling. The test stops within
ten seconds.

In all cases the receiver signs ASCII `IPvX/ROUTE-002/prefix`, one zero
byte, the height-2 checkpoint digest (32), receiver ID (32), stream ID
(16), total object size (8), contiguous prefix length (8) and SHA-256
of that prefix (32). Integers are unsigned big-endian. This is a local
test statement outside BCP. A partial prefix is not a completion receipt.

## Reproduction

Use the [STACK-002 build](../stack-002/README.md#reproduce-locally)
with the isolated container constraints of STACK-004. Use fresh output
paths. Only modes renew, expire and withdraw and senders A or B are allowed.
The capture files count both sides of each transit hop exactly once.
No host mounts or external network access.

```sh
set -eC
set -o pipefail
source_slot=A
mode=renew
COPYFILE_DISABLE=1 tar -cf - \
  bcp/__init__.py bcp/build.py bcp/core.py bcp/journal.py bcp/state.py bcp/wire.py \
  runners/bcp02/routes.py experiments/bootstrap-001/bootstrap.py \
  experiments/route-001/select_path.py experiments/stream-001/transfer.py \
  experiments/compact-001/compact.py experiments/name-001/names.py \
  experiments/name-001/vectors.py experiments/name-001/model.py \
  experiments/stack-001/network.py experiments/stack-001/peer.py experiments/stack-001/exercise.py \
  experiments/stack-002/links.py experiments/stack-002/actor.py \
  experiments/stack-002/ethernet.py experiments/stack-002/record.py \
  experiments/bootstrap-002/link_record.py experiments/bootstrap-002/boot_links.py \
  experiments/bootstrap-002/boot_actor.py experiments/bootstrap-002/native_lab.py \
  experiments/stack-004/live.py experiments/stack-004/autonomous.py \
  experiments/route-002/endpoint.py experiments/route-002/lease_lab.py |
docker run --pull=never --rm --network none --read-only --cap-drop=ALL \
  --cap-add=NET_ADMIN --cap-add=NET_RAW --security-opt no-new-privileges \
  --pids-limit 24 --memory 256m --cpus 1 --tmpfs /tmp:rw,noexec,nosuid,nodev,size=96m \
  -i "$image" /bin/sh -eu -c 'cd /tmp; tar xf -; timeout 60 /opt/lab/bin/python -I -B experiments/route-002/lease_lab.py "$1" "$2" > report.json; tar cf - report.json transfer.pcap boot.pcap' lab "$source_slot" "$mode" > "lease-$source_slot-$mode.tar"
```

Check exit status and archive contents before reading the report and both
captures. Input to the offline checks consists of report.json, boot.pcap
and transfer.pcap. The issuer capture must have 16 frames. Each data
capture must include the initial 20-frame setup. Full data and receipt
delivery costs four frames per chunk. A rejected queued chunk costs one.
Each refresh round adds eight route frames. Expect 312, 164 and 156 frames
for renew, expire and withdraw respectively. An initial renewal smoke run
used 750 ms batches. I moved the eighth batch to 4,550 ms so the queue
forms before expiry even when there are no new advertisements. The next
batch falls after expiry in all final trials.
