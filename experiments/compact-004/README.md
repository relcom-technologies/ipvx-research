# COMPACT-004 · Mixed deployments over Ethernet

Proposed lab transport for the [COMPACT-003](../compact-003/README.md)
readiness procedure. This experiment targets the [open implementation
roadmap](../../docs/ipvx-roadmap.md). It makes no assignment for public
networks. The current BCP profile and its signed inputs stay unchanged.

## Procedure for the isolated fixture

Keep full and IXC1 data on the existing experimental 0x88B5 socket.
On each upgraded port only, bind a second raw Ethernet socket to
0x88B6 on the **same interface**. Use this type only on the private
point-to-point pairs of this experiment. A READY frame has exactly
146 bytes excluding FCS. Reverse the admitted seed's source and
destination MAC addresses, append 88 b6, then the 132 COMPACT-003
bytes. Send once after first successful full admission. Never forward a
READY, echo it, install a route from it or expose it to the BCP parser.

Each transmitter looks for a pending READY on its own outgoing port
before sending another DATA or RECEIPT. No blocking wait. Verify the
interface, addresses, context, seed digest, age and neighbour signature.
Track how many full packets preceded activation per context. Use the
original authenticated sessions and the first full packet as the only
seed. No reconfiguration on later full packets. Use only full frames
for the eight outstanding retries. Always propagate a full input as
full. On a new session, old responses have no matching pending seed.
Never accept compact input without prior admitted context. The same
packet, hop, path, expiry, authorization and duplicate checks apply.

A baseline participant is the unmodified STACK-007 Python actor or
the Go actor from revision `d61a6aae23c7a8cbd942eb7e7201d2cee19ad441`
in STACK-007 mode. These actors have no readiness file descriptors,
configuration or callback. No participant gets a peer support mask.
The supervisor supplies its own mode to each actor at launch, then
closes command pipes after activation.

## Plan before execution

Use [STACK-007](../stack-007/README.md) with its private Linux veth
pairs, no external network, synthetic issuer, fixed resource limits,
independent monotonic clocks, real receipt timeouts, eight losses at R
and a two-second bound for recovery of all eight via S. Replace both
S sessions and routes after recovery. Finish the stream and hold one
test request across withdrawal. Require the original endpoint digest
and signatures, exactly four duplicates, source and relay refusal, and
zero kernel drops. Stop at a failed trial and record the reason before
any repeat.

The support string gives one bit each for A, B, R and S, in that order.
A runs Go, B runs Python. Run the following trials.

| Source | Go relay | R fault | Support | Additional fault | Application bytes |
|---|---|---|---|---|---:|
| A | R | carrier | all 16 masks | none | 8193 |
| B | S | silent | all 16 masks | none | 8193 |
| A | S | silent | 1111 | ignore, alter | 8193 |
| B | R | carrier | 1111 | ignore, alter | 8193 |
| A | R | carrier | 1111, 1110 | none | 1000000 |
| B | S | silent | 1111, 1101 | none | 1000000 |

In `ignore` the source discards incoming READY records before verification.
In `alter` both relays flip the last signature bit of their READY
records before sending. Both faults must leave the entire exchange
in full format. Without injection, each eligible pair must activate
on its own first seed and a fresh source request must eventually
use every eligible consecutive direction starting from the source.
A baseline actor must never send or receive an IXC1 frame. No READY
should be emitted by a baseline actor.

Capture the READY channel separately. Account for all 146 bytes per
record in both traffic totals and device counters. Exclude issuer bytes
from the comparison and report them separately. Verify signatures and
exact frame expansion offline. Compare every observed encoding with
the recorded activation order and upstream encoding. Captures on
different sockets can wake in different orders. Use per-port FIFO order
and the signed seed binding, never infer transmission latency from the
order of tap wakeups. The C decoder sees only expanded BCP frames.

One operator and one machine. Real-time Linux observations do not test
public networks, physical hardware, external code or live finality.

### First large attempt and repeat procedure

On 2026-12-18 at revision `7e5715bd7617ad8f01b77c5377def41182b4495f`,
all 36 short exchanges completed. In the first large attempt (A,
R in Go, carrier, 1111), the Go sender reported `UNKNOWN` on a
receipt from R. R was still active and later hit the fixture deadline.
The controller stopped with a missing R result. No new trial started.
The original success-only archive was empty, so the exact cause cannot
be identified. This attempt is excluded from successful measurements.

Hypothesis for the repeat. A retry sent before the first receipt is
processed can cause a second valid completion for an already retired
request. Reproduce that sequence under an explicit test clock. Require
the first completion exactly once, rejection of the second, replay
rejection on resubmission and no further application progress.
A reproduced error code alone does not establish historical causality.

Repeat the four large assignments with unchanged actor binaries, timing,
resource limits and assertions. On failure also preserve any available
tap files before stopping the container. Never count an incomplete tap
as a passing run. Do not promote UNKNOWN to a successful receipt.
