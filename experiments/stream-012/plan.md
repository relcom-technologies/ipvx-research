# STREAM-012 · Retry with a clock at each endpoint

## Question

Can the sender recover an authenticated 40,961-byte file on the second
path when its last retry arrives at the receiving application after the
old six-second cutoff? Can the same code recover a partially delivered
batch? Require the entire exchange to use separate monotonic clocks in
the Go and Python ports. Keep the [STREAM-011 receiver](../stream-011/README.md)
and [INTEROP-009 sender](../interop-009/sender.md) deadlines.

Inspection found that both autonomous senders timestamped acceptance
before authenticating the ACK. Check both the attempt deadline and
the current lane grant again after validation, including final digest
comparison. Require both to be live strictly before committing progress.
Reject an ACK crossing either deadline in deterministic tests.
Do not infer a past late acceptance from that ordering defect.

## Fixed controls

Use private pipes on one host. No sockets, registry, external credentials,
host configuration or deployment. Use the existing
[framed port fixture](../interop-008/ports/README.md), a fresh public
16-byte label per trial, two separate endpoints, twelve C relay instances,
two seven-hop paths and a private process for relay 7. Only this disposable
child is stopped deliberately. Give each trial a new temporary directory,
one 20-second wall guard and at most 500,000 capture bytes. Build the
ports and C library once before the series. Use the public file generator
for each sender. Check the original file digest at both endpoints and
reopen the stored file at the observer.

Run Python sender then Go sender, with the other language receiving.
For each direction execute the rows below once in order. At the specified
point stop the relay 7 child while it holds the authenticated frame.
Observe the exit and last ingress. Deliver no indication of loss,
deadline, clock, lane change or retry to either endpoint.

| Case | Interruption | Alternate input | Expected duplicate bytes |
| --- | --- | --- | ---: |
| prefix7 | Last DATA chunk of batch 3 | Immediate | 8,960 |
| final | Last primary digest ACK | Immediate | 1 |
| delayed | Last primary digest ACK | Held after last ingress | 1 |

Start the observer immediately before writing start to the receiver,
then write start to the sender. Start each endpoint clock on consuming
its own start command. Use the [sender timing bounds](../interop-008/ports/clock.md)
including the exclusive retry deadlines. In prefix7 require a retry at
or after 1,000,000 µs and an accepted ACK before 2,000,000 µs from
the first send of that batch. Leave the initial grants at 4,000,000 µs.
In both final cases renew only lane 1 at observer time 2,500,000 µs,
setting its expiry at 6,700,000 µs for each local clock. The interrupted
batch uses a 5,000,000 µs wait and a 7,000,000 µs exclusive upper bound,
both relative to its first send. Never reset a deadline during renewal.

In both final cases require A, the receiver's time just after it submitted
the primary digest ACK, below 200,000 µs. The receiver limit is A plus
7,000,000 µs, subject to the earlier lane expiry. In the immediate case
require the receiver's replacement ACK decision before A plus 6,000,000.
In the delayed case capture the alternate DATA at the receiver's link
before the observer has seen the sealed event for six seconds. Then
queue that single frame **at the observer**, until 6,200,000 µs after
it saw the sealed event. Require the receiver to process it after
A plus 6,000,000 and before both upper bounds. The planned delay is
application input delay, outside the simulated links.

For every complete DATA arrival send exactly one frame to the receiver.
Record the observer's command and response times, the receiver's
decision timestamp and its exact response. Require the comparison
cursor, stored length, duplicate count and ACK bytes to match the
recorded transfer. Leave receiver stdin open until it closes locally on
submitting the alternate final ACK. Wait for successful process exit
before returning that ACK through the relays. Expect five sender
acceptances in each case.

Apply 150,000 µs of observer tolerance to input dispatch, reporting and
exit after the terminal reply. Require ordered events and nonnegative
observation minus reported time, with the smallest observed difference
plus one microsecond bounding each endpoint's clock offset separately.
Allow no slack in an endpoint's permission or acceptance deadline.

## Required evidence

| Sender | Case | Directed edge frames | Ethernet bytes |
| --- | --- | ---: | ---: |
| Python | prefix7 | 319 | 398,813 |
| Python | final or delayed | 276 | 325,142 |
| Go | prefix7 | 318 | 397,395 |
| Go | final or delayed | 277 | 325,312 |

Expect 1,743 edge frames and 2,097,116 bytes over six trials. Retain
each PCAP, label, file digest, exit observations and both clock records.
Reconcile all ingress, authenticated bytes, renewal intervals, sender progress
and receiver decisions offline before starting the next case.
Stop on the first discrepancy and retain partial output. Commit a
correction before resuming and never replace a failed attempt.
CI only replays evidence and deterministic tests.

The observer schedules delivery and reports process exits on one
computer. This experiment cannot measure an uncontrolled network,
an IXO3 opening, independent trust or a real registry change. Clocks
have separate origins on the same host. Six runs cannot establish
a distribution or vendor independence.
