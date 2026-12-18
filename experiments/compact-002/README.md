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
