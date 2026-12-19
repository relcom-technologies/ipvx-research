# ROUTE-009 · Late receipts and the next request

## Procedure fixed before the first run

Baseline `7679edd4e30177c30ead4756f24475741c1d1921`.
The [previous series](propagation-method.md) stopped with 176 requests
awaiting receipts. This follow-up tests a **candidate application
interface** under controlled delay, loss and changes to return permission.
It uses new independent trials. It cannot resolve the old requests.
No change to the BCP wire format, trust model, retransmission policy or
admission rules is proposed here. Use the [sender task](settlement-exercise.md)
for an implementation without access to the remote journal.

One flow per trial. Hold the endpoint lock across checks, receipt journal
commit, scheduling and application report. Use the two-second ROUTE-004
limit since original dispatch, inclusive for a first receipt. Retain the
existing one-second single disjoint retry. The distinction between
ACCEPTED and COMPLETED is from [BCP 0.2](../../docs/proposals/bcp-0.2/README.md).
The release of a slot after silence and the two timing labels are local
experimental choices. Never restart an expired request automatically.
Allow the application to issue a separate command with a distinct ID.

### Schedule

Use the pinned effective reads from [the contract comparison](grant-evm-method.md)
and 14 signed BCP participants. Keep the previous initial handshakes
and advertisements. Offer X at 6,500,001 µs without a surviving path.
At T = 6,750,000 µs renew both directions of P and B in that order.
Use the paired permission rule, the signed route selector and FreshReturn.
Only authorized paths may emit or accept packets. Time below is relative
to T. There is no physical network. All hops are immediate except the
last hop of each receipt. Preserve sends and actual receive times.
An omitted arrival has time -1.

| Offset (µs) | Action |
| ---: | --- |
| 0 | Start X, block 11, primary P |
| 100000 | Send its receipt on reverse P with phase 1 or 2 |
| 1000000 | Retry the same X on disjoint B |
| 1100000 | Send the retry receipt on reverse B with phase 2 |
| 2100000 | Start a distinct command Y, ID 12, same bytes as X |
| 2150000 | Send Y's phase 2 receipt on its reverse path |
| 2200000 | Sender alone installs an unrelated enrollment or withdrawal of the return permission |
| 2500000 | Y's receipt reaches the sender |
| 4100001 | End after Y's inclusive deadline |

Use the request digest as the 32-byte phase 2 result. Check plaintext,
a single NEW write for each ID, one DUPLICATE delivery of X, and the
sender's request and receipt rows. On a local withdrawal, already queued
replies must still pass the ordinary receive checks. Keep refusals out
of the application stream. A late reply for X must never finish Y, start
another attempt, change the route hold or convert a missed deadline into
a success. Compare with the existing flow's route choice for Y. Only
a timely B reply should put the primary on hold.

Number the Cartesian product from 1, rightmost changing fastest.

1. Source 1 or 2. Orient both paths from that source.
2. First scheduled X branch P or B.
3. Its arrival 1999999, 2000000, 2000001, 2250000 or lost.
4. Phase on P, 1 or 2. B always returns phase 2.
5. The other X receipt is lost or arrives (2400000 for P, 2750000 for B).
6. The sender installs enrollment or withdrawal.

Poll at 1999999, 2000000, 2000001, 2200000, 2250000, 2400000, 2500000,
2750000, 4100000 and 4100001. At a tie, install first, process the
arrival second, and poll last. Keep only the two starts, the retry,
the authorized receipt observations and those polls in the device
exercise. Use opaque message identifiers. Preserve the first answer
from a separate context before comparing it with the participant run.
Retain all failures and document any revised hypothesis before repeating.

### Predictions

Of 160 trials predict 320 distinct application writes, 160 duplicate
DATA decisions and 22,400 frame sends. Expect 112 missing receipt
arrivals and 136 refusals on arrival. Predict 64 timely X first replies,
56 late and 40 unknown. Expect 32 Y starts on B, 80 timely Y completions
and 80 unknown. Compare every report after every event with a second
implementation. Verify public signed recordings separately. Repeat with
fresh packet IDs. This is one project operator. A replay can check
the signed encrypted bytes and model the local reports. Actual plaintext,
writes, install times and clocks still require local evidence.
