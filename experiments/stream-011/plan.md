# STREAM-011 · Elapsed time at the receiving port

## Question

Can a verified receiver accept a complete final retry after the
six-second legacy cutoff, then stop on its own if the retry never
finishes? Measure the [STREAM-008 proposal](../stream-008/final-ack.md)
with two local implementations. The sender already has [separate
elapsed-time evidence](../interop-008/ports/clock.md).

## Scope and controls

Use a fresh unprivileged receiver process and private temporary directory
for every case. Run on one host with pipes. Use no external network,
registry, credentials, wallets or privileges. Set a 12-second wall guard
per process, with a separate bounded build before trials. Use the existing
[port fixture](../interop-008/ports/fixture.py), with one fresh 16-byte
public label per trial. Give each endpoint the same provisioned lanes
and manifest as in the two-chunk [logical test](../interop-008/ports/test_tail.py).
The receiver gets no generator seed. The simulated last hop generates
43,520 bytes of SHAKE256 over the ASCII string
`IPvX STREAM-008 two-chunk test`. Use complete authenticated IXB2
frames in both directions. The original modes keep their old semantics.

The observer writes one DATA frame per command. Use 34 primary chunks
of 1,280 bytes in five batches. Expect primary ACKs at offsets 10,240,
20,480, 30,720, 40,960 and 43,520. Only the last carries the file digest.
Read the entire output as it arrives. Retain the last primary ACK at
the observer. No sender, relay or IXO3 exchange participates here.

Use a separate opt-in mode `auto7`. After the existing receiver init and
ready response, send one start command without a timestamp. Each side
uses integer microseconds from its own monotonic clock. The observer
samples its origin just before start. The receiver starts its own clock
upon reading start. Send no caller clock, timeout, finish or EOF signal.
Keep stdin open through process exit, including during silence and a
partial line. Continue reading until stdout closes.

## Fixed sequence

Execute the following table for the **Go receiver first, then Python**.
Use all four rows once per implementation. Both initial grants expire at
4,000,000 µs. A is the receiver time sampled immediately after submitting
the final primary ACK. Require A below 200,000 µs. The receiver announces
A and its fixed limit L = A + 7,000,000. D is the current lane 1 expiry.
A new grant on lane 1 changes only D. Reject any extension at or after
the previous deadline. Use the earlier of L and D as an exclusive bound
for retry processing. Check again immediately before ACK submission.

| Case | Lane 1 expiry after renewal | Alternate input | Expected outcome |
| --- | ---: | --- | --- |
| retry | 7,500,000 | Two matching chunks | Compare both, submit one replacement digest ACK and exit 0 |
| quiet | 7,500,000 | None | Close at L without an alternate ACK, exit 0 |
| grant | No renewal | None | Close at 4,000,000 without an alternate ACK, exit 0 |
| partial | 6,700,000 | First chunk and an unfinished command | Stop at D without an alternate ACK, exit 1 |

Send each renewal at observer time 3,200,000. For retries, schedule the
first alternate DATA 6,200,000 µs after observing the sealed event and
the second at 6,400,000 µs. Require both receiver decisions strictly
after A + 6,000,000. Offsets are 40,960 and 42,240. On the first match
the comparison cursor advances to 42,240 while the stored length stays
43,520. No ACK yet. On the second match require the same final digest.
In the partial case write exactly `{"op":"data","lane":1,"frames":[`
with no newline immediately after the first match. A readable partial
line must not block expiry. In every case reopen the file after exit
and require a byte-for-byte match.

The following scheduling allowances are fixed at 150,000 µs each.
Dispatch can be late within this allowance, never early. Require
nondecreasing clocks and 0 ≤ observed minus reported time ≤ 150,000
for each timestamped event. Allow the smallest such difference plus
one microsecond for rounding when checking cross-clock causality.
The partial line must start within that allowance after the reply and
before D. Expiry can wake late within the allowance, never early.
A successful retry closes within that allowance of the last data reply
and before both limits. Require process exit within the same allowance
after the terminal status. These bounds never extend a grant or L.

## Decision and preservation

Expect 36, 34, 34 and 35 complete DATA frames in the four cases.
Expect 6, 5, 5 and 5 ACKs. Across eight cases expect 278 DATA frames
and 42 ACKs. Preserve all frames, ordered commands, replies, observation
times, the fragment, file size, digest and exit status. Check every
record offline before advancing. Stop on the first discrepancy, preserve
the failed attempt and record a correction before retrying. Do not
overwrite any trial. Replay and check altered evidence offline in CI.

The observer supplies the inputs and drains the output. This does not
test a blocked output consumer, a change to registry state, forwarding
over Ethernet, end-to-end sender acceptance, clock drift, other operating
systems or independent implementations. One run per case gives no
latency distribution. Do not infer adoption or a release.
