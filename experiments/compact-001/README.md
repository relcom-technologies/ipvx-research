# COMPACT-001, lossless frame reconstruction

Proposed local experiment for [the compact data path](../../docs/ipvx-roadmap.md).
This is an offline encoding of BCP 0.2. It assigns no EtherType or wire
version. No compact record is transmitted. The original signed inputs, HPKE
ciphertext and core acceptance rules are unchanged.

## Procedure for implementers

Use the first successfully received full DATA, RECEIPT or ERROR frame as
the context on a unidirectional authenticated link. Context installation is
local to a hop. Never install from a failed, partial or unverified packet.
At most 64 contexts live for 300 seconds on a monotonic clock. A session
can expire earlier. A restart loses all contexts. Reject an unknown context.
An application can arrange a new full frame on a live authorized session.

For a validated [BCP frame](../../docs/proposals/bcp-0.2/wire-format.json),
let P be its info prefix (checkpoint through edge list inclusive). All
slices use zero-based half-open byte offsets. Unsigned integers are big-endian.
The 32-byte context ID is SHA-256 over these fields in order.

1. ASCII `IPvX/COMPACT-001` followed by one zero byte.
2. Profile ID (32), message type (1), link session ID (32), hop index (1).
3. P[0:240], P[352:356], P[360:end]. The slices bind the header checkpoint,
   owners, node identifiers, policy rule and version, key epochs, traffic
   class, hop limit and entire path. Validate P against the original frame.

The compact test record is ASCII `IXC1`, context ID (32), link sequence (8),
P[240:352] (112), HPKE encapsulation (32), ciphertext including tag, source
signature (64) and hop signature (64). The ciphertext size is the record
length minus 316. Reconstruct P with this two-byte size and two zero bytes
at P[356:360]. Recompute SHA-256 of ciphertext and of the reconstructed
immutable body. Derive sender and next node from path and hop index, rebuild
the standard header and hop fields and pass the **full** bytes including
the received link addresses through BCP verification before any action.

Reject a reconstructed payload larger than 1500 bytes. This preserves the
original maximum plaintext and reduces bytes sent for the same plaintext.
There is no claim of larger MTU or faster forwarding.

## Controls

Use the public BCP vectors and locally generated traffic. Require exact byte
equality on round trip, normal acceptance of a fresh packet, and rejection
of replay, modification, wrong link, expired context, revoked permissions and
loss of state after restart. Account for the initial full frame on every
link. Byte comparisons exclude Ethernet overhead. Negotiation, loss recovery
for the context and measurements over real links are open.

```sh
python3 -B -m unittest discover -s experiments/compact-001 -v
python3 experiments/compact-001/sizes.py
PYTHONPATH=. python3 -B experiments/compact-001/benchmark.py
```

## Local results, 2026-12-18

Nine public packet vectors reconstructed exactly. At N nodes, a BCP payload
of P plaintext bytes costs 716 + 72N + P bytes. Once a matching context
exists, a test record costs 332 + P bytes. With P = 128 the following
values apply per link. The first frame always has the full cost.

| Hops | Full | Later record | Maximum plaintext |
|---:|---:|---:|---:|
| 1 | 988 | 460 | 640 |
| 2 | 1060 | 460 | 568 |
| 3 | 1132 | 460 | 496 |
| 4 | 1204 | 460 | 424 |
| 5 | 1276 | 460 | 352 |
| 6 | 1348 | 460 | 280 |
| 7 | 1420 | 460 | 208 |

The [local relay benchmark](result.json) fed the same 256 signed DATA
frames to each mode on A–R–B. Each round began with empty context state,
a pre-established session and an in-memory journal. One warmup per mode
preceded eight alternating rounds. The table shows medians. Time includes
reconstruction, core checks and a byte comparison. It excludes sender
encoding, link I/O, state synchronization, egress signing and application
processing. The logical clock is fixed within the session.

| Relay input | Total bytes | CPU µs/frame | Batch ms | Frames/s |
|---|---:|---:|---:|---:|
| Full | 271360 | 113.332 | 29.014 | 8823 |
| Compact | 118360 | 122.631 | 31.399 | 8153 |

The smaller representation used 56.4% fewer input bytes and 8.2% more
process CPU per frame in this sample. Results depend on host and load.
The byte savings are deterministic. These timings do not establish link
throughput or justify changing BCP 0.2.

The later [COMPACT-002 experiment](../compact-002/README.md) sent
compact records over private virtual Ethernet and tested cache loss.
Its measured link totals are separate from the offline estimates below.

## Accounting on STACK-007 captures

The [20 input recordings](../stack-007/README.md) contain full frames.
After verifying each recording, [Python](account.py) and
[Go](../interop-001/goreceiver/lab_compact.go) separately encoded 128,480
records offline, reconstructed the original bytes and compared results
against the [per-trial totals and hashes](window.json). Both programs
retained control traffic, the first admitted packet of each context
and the final denied probe at full size. The loss of four DATA and four
receipts is reflected in the actual frames available on each hop.

| Trial | Data-link frames | Contexts | Compact records | Observed bytes | Estimated bytes |
|---|---:|---:|---:|---:|---:|
| Early withdrawal at 5,120 bytes | 196 | 8 | 168 | 206,608 | 105,808 |
| 8,193 bytes complete | 307 | 12 | 264 | 324,068 | 165,668 |
| 1,000,000 bytes complete | 31,383 | 12 | 31,256 | 35,291,658 | 16,538,058 |

These totals sum both directions on both hops, including the recorded
14-byte Ethernet headers, without issuer links, PCAP record headers,
FCS or physical-layer overhead. For each long transfer the estimate
contains 51,636 control bytes, 13,524 context setup bytes, 8,534,944
subsequent DATA bytes, 7,936,992 subsequent receipt bytes and 962 bytes
for the denied probe. The estimated reduction is 53.14%. These totals
assume both ends know which contexts were installed. No negotiation,
extra framing, state loss or context recovery traffic was modeled.
All trials fit within the cache limit and lifetime. No compact record
crossed a link. The comparison cannot predict CPU cost or throughput.

To reproduce a trace fingerprint, initialize SHA-256 with ASCII
`IPvX/COMPACT-001/pcap` and one zero byte. In capture order append a
two-byte big-endian length and the corresponding 14-byte original link
header followed by the full or compact payload. The length includes the
14 bytes. Both the length and the domain are for the hash only. Start
each capture with an empty map keyed by the first 12 Ethernet bytes and
context ID. Contexts are local to the directed link. Session renewal
changes the ID and requires another full frame. Skip the final denied
probe when updating contexts. Never use a digest as an admission check.

Use the [STACK-007 offline prerequisites](../stack-007/README.md#reproduction).
The short tests need only the repository. With the long recordings
available, set `IPVX_WINDOW_CAPTURES` as described there and run

```sh
python3 -B -m unittest discover -s experiments/compact-001 -v
comparison=$(mktemp)
python3 -I -B experiments/compact-001/account.py "$IPVX_WINDOW_CAPTURES" > "$comparison"
cmp experiments/compact-001/window.json "$comparison"
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run 'TestEthernet(WindowReplay|CompactAdmission)' -count=1 -v ./...)
```
