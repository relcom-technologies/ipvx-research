# COMPACT-002 · Mixed compact Ethernet and context recovery

Proposed lab profile for the [IPvX roadmap](../../docs/ipvx-roadmap.md).
It uses [COMPACT-001 records](../compact-001/README.md) on dedicated
test links. It assigns no protocol version or public EtherType. The
original BCP 0.2 frames, signatures and admission rules remain unchanged.

## Procedure for implementers

Both ends must explicitly select this experiment before using the link.
Keep Ethernet addresses and experimental type 0x88B5. In this fixture
only, the first four payload bytes distinguish a full BCP0 frame from
an IXC1 record. Control frames always use BCP0. Apply the original MTU
to the expanded packet. Do not try another decoder after a rejection.

1. For a new outgoing context send a full signed packet. Keep the
   context locally, keyed by directed port and the COMPACT-001 ID.
   Later packets may use IXC1. A DATA retransmission always uses BCP0.
   A transit node forwards a full input in full. An endpoint answers
   full DATA with a full receipt. This propagates recovery to the far
   link and back without a separate cache miss protocol.
2. Install a receive context only after successful full packet admission.
   For compact input, look up the context on the incoming port. Expand
   with the actual received Ethernet addresses and run the complete
   verification path. An unknown context causes a silent drop without
   forwarding, reply, delivery, replay floor change or cache installation.
   Expired entries and lost state require another full packet. Keep at
   most 64 entries per direction per actor, for at most 300 seconds and
   no longer than the session. This fixture runs for less than 60 seconds,
   clears both tables at session replacement and removes failed ports.
3. The sender relies only on its normal receipt timer and attempt budget.
   Never change the message ID or request hash for a retry. Require a
   fresh packet ID. Recheck authorization even on a cache hit. The final
   held probe is expanded before withdrawal but checked only afterwards.

## Plan before measurement

Use the [STACK-007 loss pattern](../stack-007/README.md), enrollment,
isolated eight-pair Linux fixture, CPU and memory constraints, signed
endpoints, five-second lease, renewal schedule and two-second recovery
limit. One process per actor under one administrator. No commands after
activation. Always renew both S sessions after recovering eight requests.
Stop on an error and retain the evidence before any repeat.

Run the following modes with identical sender pacing. Cap sending after
chunk 17 on the renewed path until it is confirmed. This limits the
number of cache misses to one. The cap applies in every mode.

| Mode | Encoding | On S after session renewal |
|---|---|---|
| plain | full | retain all state |
| compact | compact | retain all state |
| data | compact | evict the receive context after admitting DATA 16 |
| receipt | compact | evict the receive context after admitting receipt 16 |

In eviction cases require the next IXC1 record to be discarded and the
retry to arrive in full at least 1,000 sender clock ticks (ms) after
the original attempt. Require a full authenticated setup at S and a
verified receipt at the source within two seconds of the miss, then
further compact traffic. Expect one extra frame for DATA loss or three
for receipt loss, including one more delivery duplicate in the latter.
Require refusal of the held probe at S, refusal of new source traffic,
zero kernel drops, equal application digests and complete link accounting.

Use A as Go and B as Python. Run both senders with Go as R under carrier
loss and as S under silent loss. Run all four modes for these four
assignments at 8,193 bytes. At 1,000,000 bytes run plain and compact for
all four, data eviction for A with Go R and B with Go S, receipt eviction
for A with Go S and B with Go R. Measure actual link bytes, per-process
CPU, time to completion and recovery. Decode the expanded capture in C
and verify signatures, sessions, frame order and content commitments
offline in Python and Go. Separate application and issuer traffic.
No conclusion about independent authorship, production negotiation,
physical links or public deployment follows from this fixture.

## Run log

The initial launch at d04e096 stopped before fixture creation. Python
isolated mode omitted the local directory and could not load `expand`.
Add the known source directory to the lab entry point, retain isolated
mode and verify the imports before beginning the series again.

At 796d492 the first plain trial stopped on the C or link comparison.
Replaying the earlier full STACK-007 capture reproduced a link accounting
error. The decoded byte stream, frame totals and byte totals agreed.
The tap grouped broadcast HELLO bytes under destination 255. Match each
HELLO nonce to one CHALLENGE to recover the directed port, as in the
authenticated replay. Check all complete short full captures against
their kernel counters before repeating. Neither initial trial counts
toward the measurement set.

## Results on 2026-12-18

All [28 trials](evidence) at [5895908](https://github.com/relcom-technologies/ipvx-research/commit/589590887ef49ef03188e63946c7318687734268)
passed the local criteria. Each row gives the counts per transfer.
Ethernet bytes include link headers, both hops in both directions,
handshakes, advertisements, retransmissions and the probe. They exclude
PCAP metadata, physical-layer overhead and the separate issuer links.

| Bytes delivered | Mode | Runs | Frames | IXC1 records | Ethernet bytes |
|---:|---|---:|---:|---:|---:|
| 8,193 | plain | 4 | 307 | 0 | 324,068 |
| 8,193 | compact | 4 | 307 | 237 | 181,868 |
| 8,193 | data | 4 | 308 | 234 | 184,814 |
| 8,193 | receipt | 4 | 310 | 236 | 185,868 |
| 1,000,000 | plain | 4 | 31,383 | 0 | 35,291,658 |
| 1,000,000 | compact | 4 | 31,383 | 31,229 | 16,554,258 |
| 1,000,000 | data | 2 | 31,384 | 31,226 | 16,557,204 |
| 1,000,000 | receipt | 2 | 31,386 | 31,228 | 16,558,258 |

In the four long compact trials without eviction, Ethernet usage fell
53.09% against the matched plain controls. This cost 16,200 bytes more
than the prior [offline estimate](../compact-001/README.md#accounting-on-stack-007-captures).
All eight retries stayed full on both hops in both directions. The
estimate counted only the first one in full. The final held probe used
IXC1, saving one further 600-byte difference. The net increase is 27 × 600.

### Time and CPU for 1,000,000 bytes

Elapsed seconds run from activation to the final verified receipt and
include the scripted outage. CPU seconds sum user and system time on the
four actors from activation through their exits, including withdrawal.
They exclude the controller, issuer and offline review. Python used
process CPU time and Go used Linux process resource usage. The common
Linux kernel ran all four actors under the same one-CPU container limit.

| Source | Go relay | Mode | Elapsed s | Actor CPU s | Cache miss to receipt s |
|---|---|---|---:|---:|---:|
| Go | R | [plain](evidence/a-r-carrier-plain-1000000/report.json) | 17.804 | 16.204 | — |
| Go | R | [compact](evidence/a-r-carrier-compact-1000000/report.json) | 21.771 | 19.765 | — |
| Go | R | [data](evidence/a-r-carrier-data-1000000/report.json) | 27.245 | 23.988 | 1.026 |
| Go | S | [plain](evidence/a-s-silent-plain-1000000/report.json) | 18.845 | 17.105 | — |
| Go | S | [compact](evidence/a-s-silent-compact-1000000/report.json) | 17.792 | 16.342 | — |
| Go | S | [receipt](evidence/a-s-silent-receipt-1000000/report.json) | 19.912 | 17.437 | 1.009 |
| Python | R | [plain](evidence/b-r-carrier-plain-1000000/report.json) | 16.388 | 15.040 | — |
| Python | R | [compact](evidence/b-r-carrier-compact-1000000/report.json) | 17.192 | 15.843 | — |
| Python | R | [receipt](evidence/b-r-carrier-receipt-1000000/report.json) | 18.388 | 16.044 | 1.011 |
| Python | S | [plain](evidence/b-s-silent-plain-1000000/report.json) | 16.675 | 15.278 | — |
| Python | S | [compact](evidence/b-s-silent-compact-1000000/report.json) | 38.196 | 35.521 | — |
| Python | S | [data](evidence/b-s-silent-data-1000000/report.json) | 18.292 | 16.042 | 1.012 |

The medians across the four plain and four compact runs were 17.239
and 19.781 s, respectively, or about 58,007 and 50,553 delivered bytes/s
at those median times. Median actor CPU was 15.741 and 18.053 s.
The slowest compact run is included. Its cause is unknown. Every
combination ran once. The sample supports a byte comparison. A timing
claim needs repeated, interleaved trials with controlled host load.

All eight receipts recovered 0.989–1.055 s after R's last decision.
The 12 cache misses recovered in 1.003–1.026 s. Every full retry
retained the original message and request hash with a fresh packet ID.
In these captures the interval at the source tap between the original
DATA and its retransmission was 1.001677–1.010575 s. The timer uses
the sender clock. The tap runs separately and can observe scheduling
delays. The offline checks compare both sender ticks with tap times.
A lost receipt caused one extra authenticated duplicate. No extra
application delivery was reported. S rejected the held probe after
withdrawal and the sender refused further traffic.

Python and Go checked all 381,532 data-link frames and 504 issuer
frames, including 252,652 real IXC1 records on the data links. The
tap keeps its own contexts across the injected actor eviction so it
can reconstruct and authenticate the discarded input. The [C decoder](../wire-001/README.md)
checked expanded frames only. Both endpoint signatures agreed on the
object digest. The public review cannot decrypt the stream, confirm
storage independently or prove a physical disconnect. All actors and
the synthetic issuer remain under one operator. These runs used
preconfigured support, one intentionally isolated cache miss and an
uninterrupted kernel. Unexpected misses stop the fixture. Negotiation,
lost setup under continued traffic and persistent recovery remain open.

## Offline review

Use Python 3.13 with [the pinned packages](../../bcp/requirements.lock)
and Go 1.26. The short trials include the original captures. The long
ones include only the reports and issuer captures in Git. Without the
separate archive the Python tests check reports and signed statements,
and the Go tests check issuer history for long trials. For full replay,
export `IPVX_COMPACT_CAPTURES` as the absolute path of the archive's
extracted `evidence` folder before testing.

```sh
python3 -B -m unittest discover -s experiments/compact-002 -v
python3 -I -B experiments/compact-002/verify_link.py experiments/compact-002/evidence/b-s-silent-receipt-8193
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run 'TestEthernet(CompactLinks|PortMiss|LinkVectors)' -count=1 -v ./...)
if test -n "${IPVX_COMPACT_CAPTURES:-}"; then
  for trial in "$IPVX_COMPACT_CAPTURES"/*-1000000; do
    python3 -I -B experiments/compact-002/verify_link.py "$trial" || exit 1
  done
fi
```

[INTEROP-003](../interop-003/README.md) provides 96 individual link
decisions for external readers without requiring a live lab.

## Repeat the isolated lab

Use the [STACK-006 procedure](../stack-006/README.md#repeat-the-isolated-test)
with these changes. Extract revision
`589590887ef49ef03188e63946c7318687734268`. Use ARM64 Go binary SHA-256
`07fd978f7ad0eddfc0bde92b1dac92cfe54030738e6a08df8ff94526cc26e0a4`.
Keep all listed sources and add the following paths to the input tar.

```text
experiments/stack-007/window_peer.py
experiments/stack-007/window.py
experiments/compact-002/port.py
experiments/compact-002/expand.py
experiments/compact-002/link.py
```

Invoke `experiments/compact-002/link.py` instead of the earlier entry
point. Pass source, Go relay, fault, **mode** and byte count in that
order. Use the same container restrictions, separate archive per trial
and no external network. The first plain and compact mode order was
reversed for Go S relative to Go R. The live measurements include no
permanent deployment or traffic to public peers.
