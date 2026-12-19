# STREAM-002 · A leased bulk channel after BCP setup

## Scope and predeclared procedure

Does the file transfer survive the loss of an interior forwarding process
when every adjacent link still has carrier? Can the destination independently
reopen and verify 1,000,000,000 bytes received over Ethernet with no IP
route? Test both directions. Keep [STREAM-001](../stream-001/README.md)
and BCP 0.2 unchanged. The following proposal adds a distinct bulk protocol
in an isolated lab. It has no public EtherType or production designation.

The lab uses the [ROUTE-003](../route-003/README.md) public identities,
initial synthetic checkpoint, 42 logical nodes, 52 Linux veth pairs and
twelve signed alternatives. Run the existing 52 session negotiations
and full route discovery. Require both endpoints to learn all twelve
paths. Select the least expensive and then the least expensive with no
transit node on the original. Check each direction separately including
the connection, traffic class and ciphertext size needed for bulk.
Open both seven-hop routes with BCP DATA and a reverse RECEIPT. Keep
the route and session checks in force after opening. Renew the signed
advertisements in both directions every 1.5 seconds while transferring.
Stop using any expired grant. Allow less than five seconds per grant
and stop before the 200 second session expiry.

* Use fourteen separate Go processes for the two endpoints and the twelve
  selected transit nodes. One local Python driver owns BCP control and
  supplies each process only its admitted ports, link keys, context
  identifiers and local expiry times. Only endpoints get content keys.
  Separate setup and bulk Ethernet sockets on the same links. The one
  operator, trusted driver and public test keys give no operator isolation.
* Send the deterministic byte sequence 0 through 250 repeatedly. Bound
  each chunk to 1280 bytes of plaintext. Send at most eight chunks
  before requiring an authenticated cumulative acknowledgement. Encrypt
  each direction separately. Require a new authenticated hop envelope
  on every link and strict sequence checking. Keep only a batch in
  flight. Stage the received file on a private temporary filesystem.
  Require sync, reopen and SHA-256 verification before the final
  acknowledgement. Compute the source hash separately.
* Hold the first batch starting at floor(total / 20480) × 10240 on
  ingress to the middle relay 7. Stop its separate bulk process with
  SIGKILL before forwarding that batch. Confirm the exit, keep every
  interface up and make no registry change. No process status or fault
  offset goes to the sender as a recovery signal. After one second
  without an answer retry just the outstanding batch once on the
  disjoint route and keep using that route. Require the complete
  retry to be acknowledged within two seconds of the initial attempt.
  Abort on unexpected loss, invalid input, changed contents, expiry
  or further timeout. Allow five seconds for final file verification.
* Use a disposable Linux ARM64 container per case, no external network,
  host mounts, wallet or real credentials. Limit to 4 CPUs, 2560 MiB of
  memory, 192 tasks, 1400 MiB of temporary file storage and 220 seconds.
  Keep a read-only root. Only the supervisor sets up private veth pairs
  and opens raw Ethernet sockets. Drop capabilities before processing
  network traffic. Check that the interfaces have no IP addresses,
  the namespace has no routes and carrier stays present. Remove the
  links and temporary filesystem. Test small transfers in both directions
  first, then 1,000,000,000 bytes from 1 to 2 and from 2 to 1.
* Preserve every BCP frame. Record counts, octets and incremental SHA-256
  per directed bulk link independently at send and receive. Check exact
  agreement with Linux counters and zero drops. Require a complete
  small-case trace. For large cases retain boundary samples including
  the first, failed, retried and final batches. Full bulk captures exceed
  the available disk budget. Keep hashes separate from raw evidence.
  Require independent decoding of the samples and a second whole-file
  hash before cleanup. Preserve failed trials and amend this procedure
  before repeating.

This is a fixed-window, single-stream transfer on a closed local network.
The application writes a real file to temporary storage. It makes no
power-loss durability, congestion fairness, public-network performance
or independent implementation claim. The BCP profile authenticates the
opening exchanges. Bulk chunks use this experimental framing. They do
not represent a billion bytes of individual BCP 0.2 DATA messages.

## Replay contract for a separate implementation

The [sender deadline clarification](../stream-003/README.md#sender-deadline-clarification)
applies to this replay. The recovery ACK must be accepted strictly
before two seconds have elapsed since the first attempt.

Use [inputs.json](evidence/inputs.json) and the four control captures it
names. Check each SHA-256 first. Use the initial public registry, test key
seeds, clock and Ethernet interface map in [ROUTE-003](../route-003/README.md).
Ignore that experiment's later changes and schedules. Start fresh for each
case. Here H is SHA-256, || denotes byte concatenation, quoted labels
are ASCII and NUL is one zero byte. Integers on the wire are unsigned
big-endian. All test private keys are reproducible. These captures provide
no confidentiality.

### Opening and renewal

Read the control PCAP as BCP 0.2 on experimental EtherType 0x88b5. For
each record take its timestamp in microseconds minus `anchor_us` as the
tap time, between the preceding receive and `observed_us[i]`. These are
monotonic times relative to trial start. The current receiver is
`receiver[i]`, including for broadcast. Use the ROUTE-003 synthetic time
base for BCP. Verify all session, signature, sequence, route, policy
and timing checks. Require 52 three-frame handshakes and 68 advertisements
per direction. Confirm both endpoints learn all twelve alternatives.

The next 28 frames are two OPEN exchanges. At each `picked_us` choose
the cheapest permitted route, excluding all previous interior nodes for
the second choice. From node 1 the selected paths are
`1 3 4 7 13 19 22 2` and `1 23 24 27 33 39 42 2`. Reverse both lists
for source 2. Carry one BCP DATA over seven hops. At `return_us` check
the exact reverse path separately and return the normal phase-one receipt
with empty result. Each OPEN plaintext is exactly 124 bytes.

| Bytes, zero-based | Value |
| --- | --- |
| 0–3 | `IXO2` |
| 4–19 | Fresh 16-byte stream ID, common to both paths |
| 20–27 | Total object length |
| 28–59 | H of the byte sequence whose byte i is i modulo 251, starting at i = 0 |
| 60–91 | New 32-byte DATA key |
| 92–123 | New 32-byte ACK key |

Require all four content keys to be different and nonzero. The message
ID is H("IPvX/STREAM-002/open" || NUL || plaintext), the request hash
is H(plaintext) and the path context is H of the complete BCP immutable
DATA bytes for that OPEN, including the origin signature. Bind a matched
receipt to the same request. The 60-second OPEN packet lifetime bounds
delivery of that packet. Data forwarding requires the live sessions and
separate renewable grants described below.

For each `renewals` entry, index 0 identifies the primary path and 1
the alternate. Consume fourteen fresh signed advertisements, seven
from destination to source and seven in reverse. Check the original
connection in each direction, traffic class 0 for DATA and 1 for ACK,
and permission for ciphertexts up to 1308 and 60 bytes respectively.
The driver accepts a renewal taking less than 500,000 µs, then grants
use from `end_us` until strictly before `start_us + 4500000`. Require
continuous coverage for each active path with deadline at most
190,000,000 µs. A new round starts after a wait of 1,500,000 µs.
Both lanes have initial grants. The controller stops renewing lane 0
after `kill_confirmed_us`. Its last grant remains in force through the
injected failure. Workers apply deadlines locally. The control process
provides these grants over private pipes. It owns the test identities,
selects the routes and provisions the workers.

### Bulk frame

Each `samples` key is the decimal receiving node ID. Read its array in
order. Each record contains receive time `us` on the same clock and
`raw`, standard padded Base64 of the Ethernet frame without FCS.
Use destination and source addresses 02:00:00:00:00:nn with the node
number in the last octet, then EtherType 0x88b6. The next 64 bytes are
the header. Offsets below start immediately after EtherType.

| Bytes | Field |
| --- | --- |
| 0–3 | `IXB2` |
| 4 | 1 for DATA, 2 for ACK |
| 5 | Hop from 0 to 6 along the transmitting direction |
| 6–7 | Chunk count, 1 to 8, identical for a batch and its ACK |
| 8–39 | Path context |
| 40–47 | First byte position of the batch |
| 48–55 | Chunk byte position for DATA, cumulative next byte for ACK |
| 56–63 | Per-directed-link sequence, starting at 1 for this channel |

Append a fresh random 12-byte nonce, AES-256-GCM ciphertext under the
path's corresponding key, its 16-byte tag and a 32-byte HMAC-SHA256.
GCM associated data is header bytes 0–4 followed by 6–55 inclusive.
Authenticate the entire frame from the first Ethernet octet through
the GCM tag with the link HMAC. For adjacent nodes a sending to b,
let T be H("IPvX/ROUTE-003/bulk/" || decimal(a) || "/" || decimal(b))
with no leading zeros. The lab link key is
H("IPvX/STREAM-002/lab-link" || NUL || T || context || session)
where session is the BCP session ID on that hop. This public derivation
only supports replay and controlled measurements. Real deployments
would need authenticated private key establishment.

Check the neighbour, grant, HMAC, context, direction, hop and sequence
before use. Relays change Ethernet addresses, hop, sequence and link
HMAC. The sealed data stays byte-identical across hops. Endpoints also
verify the GCM tag. DATA positions advance by 1280 bytes, with a shorter
final chunk when necessary. Use the largest remaining batch up to eight
chunks. ACK position is min(first + count × 1280, total). Its plaintext
is empty until the last ACK, which carries the verified 32-byte file
digest. Require contiguous delivery and no repeated ACK or appended
duplicate. Abort on any malformed record or incomplete batch.

For a short case replay every ingress. For a large case check batches
starting at 0, cut − 10240, cut and the last multiple of 10240 strictly
below total. At cut follow all eight DATA frames to node 7 on the primary
and stop there. Check the retry starting at cut on the alternate, with
fresh encryption. Derive the DATA sequence as 1 + (offset − base) / 1280
and the ACK sequence as 1 + (first − base) / 10240, with base 0 or cut
respectively for the primary or alternate. Check causality per hop,
ACK and retry. There are no raw records for the intervening positions
in the large cases. Report those gaps explicitly.

## Measurements on 2026-12-19

The procedure was committed at `b93eab7f7bb5d97fbbaa22e764f935b1aa269df8`.
The four trials used `dcff6c53f89a40279bdb14f4e2c8e33d1cb8af15`
and one Linux ARM64 worker binary built with Go 1.26.4, SHA-256
`b740a8eac5a193033b0ec0aa60c87bcff12f45eb98adc96fc86a4f0caddaf052`.
Each row is one observation. Sender time includes waiting for the
missing batch and verification at the receiver. It excludes setup,
source hashing, the supervisor's additional read and teardown.
Recovery spans the first attempt through verification of the retry ACK.

| Case | Sender seconds | Recovery seconds | Control frames | Bulk frames over all hops | Saved bulk frames |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 → 2, 40961 B | 1.006321 | 1.003271 | 348 | 290 | 290 |
| 2 → 1, 40961 B | 1.008670 | 1.006063 | 348 | 298 | 298 |
| 1 → 2, 1 GB | 31.112719 | 1.004515 | 768 | 6152373 | 234 |
| 2 → 1, 1 GB | 29.661350 | 1.007429 | 740 | 6152381 | 242 |

The 1 GB faults occurred at offset 499998720. Waiting took 1.001955 and
1.005222 seconds. The retry took another 2.560 and 2.207 ms respectively.
The receiver wrote 1,000,000,000 bytes once in each case. The sender,
receiver and separate reread agreed on SHA-256
`92e0068bc0fe3b1fbdbc4c146a08ae7395eeb724ae85c1b737c86f3b7cb57f4e`.
Useful rates were 257.130 and 269.711 Mbit/s on this host. The 32 and
30 path grants include the initial pair. The two large trials accounted
for 7,849,058,418 and 7,849,069,762 bulk octets across all hops.
The per-direction digest covers the concatenation of each two-byte
frame length and the corresponding complete frame in order. All 28
directed worker pairs agreed per trial. Kernel counters for all 104
interfaces matched control plus bulk with zero reported drops.

The Python audit checks all control packets, worker claims, event times,
file hashes, counts and raw samples against the schedule. It can recompute
all bulk link hashes for the small transfers. For each large transfer
it checks only 33,280 unique destination payload bytes directly. The
rest relies on observed whole-file digests, independently maintained
link totals and the one operator's records. The test did not cover
concurrent flows, a registry update during a stream, partial delivery
within the interrupted batch, a second failure or multiple sites.

## Reproduction from a checkout

Install the dependencies in `bcp/requirements.lock` with Python 3.13
and use Go 1.26. From the repository root these checks are offline.

```sh
python3 -B -m unittest discover -s experiments/stream-002 -v
(cd experiments/stream-002 && go test -count=1 . && go vet .)
python3 -I -B experiments/stream-002/make_inputs.py | cmp - experiments/stream-002/evidence/inputs.json
python3 -I -B experiments/stream-002/verify.py experiments/stream-002/evidence/a-1000000000 1 1000000000
```

For a new isolated measurement use a dedicated Linux ARM64 Docker
environment and build the [STACK-002 image](../stack-002/ethernet.Dockerfile)
from the repository root. Supply its local immutable image ID in
`IMAGE`. Review the limits in [capture.sh](capture.sh) first. Use a new
private output directory. Each capture requires temporary NET_ADMIN and
NET_RAW in its own network namespace. The bulk workers inherit bound
sockets after the driver drops capabilities. Live trials stay outside
CI. Preserve partial archives if any command fails.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/stream-002
(cd "$lab" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -o "$out/worker" .)
for size in 40961 1000000000; do
  for source in 1 2; do
    label=a
    if test "$source" = 2; then label=b; fi
    trial="$out/$label-$size"
    bash "$lab/capture.sh" "$IMAGE" "$out" "$source" "$size"
    python3 -I -S -B "$lab/unpack.py" "$trial.tar" "$trial"
    python3 -I -B "$lab/verify.py" "$trial" "$source" "$size"
  done
done
```
