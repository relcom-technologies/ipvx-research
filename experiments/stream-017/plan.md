# STREAM-017 · Can repeated ROUTE exchanges outlive the registry view?

Start from [STREAM-016](../stream-016/README.md) at
`914e6ff152c31d95f20a92149c6b195156cf461e`. When every notice is lost, the old
permissions were still usable in that experiment. The existing lab lease
already stops at 190 seconds per opening. The open question is what
happens when the **registry deadline comes first**, including when
another opening would start with the same old header.

Test a [local expiry rule](profile.md) using only private pipes, an
in-memory circuit, 42 synthetic identities, two fresh IXO3 receipts,
two disjoint paths, public fixture keys and the STREAM-014 files.
Run the actual Python and Go file workers and all twelve C relay instances.
Use deterministic integer clocks for the exact boundary tests. These
are functional measurements, with no network timing or finality claim.
Use one controller and simulated registry. No external process service,
network adapter, live light client, account, wallet or write to a chain.

## Repeatable schedule

Run Python as sender 2 first and Go as sender 1 second. For each
source run the following rows in order. Start a fresh exchange each
time. Stop the series on the first unexpected outcome, retain partial
evidence and record any procedure correction before a new series.
Allow up to 20 real seconds per trial.

Use an authenticated synthetic C = L dated 1,790 seconds before
the start of the BCP fixture. Its setup takes 2,040,320 µs. Relative
to completion of setup, the first stale instant is H = 8,959,680 µs.
Only the last row opens with a header one second younger, so H there
is 9,959,680 µs. T below denotes the fixed instant 8,959,680 µs in
every row. The original, unchanged 190-second cap also applies.

| Row | Last action | Expected sender | IXB2 crossings |
| --- | --- | --- | ---: |
| before | Final ACK accepted at T−1 | confirmed | 287 |
| data | Second repeated DATA held at relay four until T | stopped | 277 |
| after | Same hold until T+1 | stopped | 277 |
| receive | Receiver asked to process second repeated DATA at T | stopped | 280 |
| ack | Repeated ACK held at relay four until T | stopped | 284 |
| accept | Sender asked to process the repeated ACK at T | stopped | 287 |
| over | All eight offered H+1 after the fifth exchange | stopped | 266 |
| younger | Final ACK accepted at T | confirmed | 287 |

1. Use four 10,240-byte batches on the primary at 100,000, 200,000,
   300,000 and 400,000 µs. At 3,200,000 µs send the last 2,560 bytes.
   Drop the first submission of its digest ACK and disconnect the
   20-node transit site. Verify the complete 43,520-byte file even
   on refusal. All worker commands are atomic in simulated time.
2. Run a real 14-frame signed BCP refresh in both directions on the
   alternate path at 1.5, 3, 4.5, 6 and 7.5 seconds, advancing one
   microsecond per control ingress. Use the same lease controller
   model as STREAM-013/014. Check both endpoints, all six alternate
   relays, both permissions and the original sessions. The proposed
   expiry is the minimum of the start plus 4 seconds and H.
   A fifth exchange with no available extension creates no grant.
   In `over` deliberately pass H+1 to all eight after that exchange.
   Each must reject it even though the previous grant is live and
   the proposed duration is short enough.
3. At 3.5 seconds issue a signed synthetic DATA withdrawal for the
   current pair in every row except `younger`. Hold it back from
   all participants. Authenticate it separately offline. The expected
   stopping reason is age or a grant beyond H. No recipient is
   entitled to claim that it learned of the withdrawal.
4. Except in `over`, switch on timeout at 8.6 seconds and repeat the
   final two blocks on the alternate path. Authenticate the fourth
   ingress and construct the next-hop bytes before each scheduled
   relay hold. Test the original expiry again immediately before
   release. Never send a refused output. For the endpoint holds,
   deliver the complete frame to the queue at 8.6 seconds and delay
   just the endpoint command. A missing ACK never earns completion.
   At H check the state deadline, all six C relays and any remaining
   unconfirmed endpoint. Require explicit refusal of incomplete
   work. A completed receiver may close normally.
5. Replay all three inputs to the conclusion: both authenticated
   captures, the endpoint and relay records, and the checkpoint and
   clock evidence. Check missing or mixed records, false deadlines,
   changed frames, missing refusals and modified signatures. Confirm
   that a new opening against a cached header inherits only its
   remaining time. Check failed mandatory reads and accumulated
   clock drift separately against the NET-001-L offline fixtures.

The goal is a bound on local use of stale state through repeated
renewals. No claim about time since a transaction, whether all nodes
saw a notice, or performance during a real partition follows.
