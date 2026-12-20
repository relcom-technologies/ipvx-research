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

## Results from the first two series

Method and client instructions at `2408509568c5f26ba0d07d1ab2f073da6eff27d9`.
The sender, queue, reader of signed frames and C99 source were fixed
at `1c5d92f7cd22ca3d69c8ab318af83160684fe018`. The [first run](settlement-first.json)
used that revision. The repeat used its temporary combination with
#92 at `6324a3353dca881e820c2ae90131d221d508bf54`. The local EVM reproduced the pinned
contract input and the preceding 32 contract cases. The
[public review](settlement_review.py) and [checks](test_settlement.py)
are at `00aaa8a5dc3e860ace62f049b626a8d26842e68d`.

### What the client knew

Counts below are per series. The 160 trials represent 152 different
combinations of source, return timing, phase and registry update.
When both X replies are lost, either choice of first branch gives
the same schedule. Those eight pairs were retained as specified.
Different schedules can give the same visible client inputs.

| Final state for X | First reply | Completion | Trials |
| --- | --- | --- | ---: |
| COMPLETED | On time | On time | 48 |
| COMPLETED | On time | Late | 4 |
| COMPLETED | Late | Late | 46 |
| ACCEPTED | On time | Unobserved | 12 |
| ACCEPTED | Late | Unobserved | 10 |
| UNKNOWN | Unobserved | Unobserved | 40 |

Of 64 timely X first replies, 48 established completion by the limit.
Another 56 X first replies arrived late. All 32 timely B replies
selected B for Y. The remaining 128 Y requests used P. In the 80
enrollment controls Y completed on time. In the 80 withdrawals Y's
receipt reached a sender that could no longer accept it and Y ended
UNKNOWN. The recipient had recorded Y in all 160 cases.

* In 32 trials, 36 authorized receipts for X arrived while Y was
  waiting. All 36 left Y active. Another 20 arrived after Y completed.
  None changed Y's result. The second command was explicit even though
  X and Y had identical 208-byte payloads and request hashes.
* Case 3 accepted X at 1,999,999 µs. Y completed at 2,500,000 µs.
  X then completed at 2,750,000 µs. X kept its timely first response
  and recorded a late completion.
* In case 59 the retry completed X one microsecond after the deadline.
  An older ACCEPTED for X arrived at 2,400,000 µs while Y waited.
  X remained completed late. Y completed on its own receipt.
* In case 60 the same earlier completion survived a subsequent local
  withdrawal. The two remaining arrivals were refused. Y remained
  in WAIT at 4,100,000 µs and became UNKNOWN one microsecond later.

### Observations and reproducibility

Each series sent 22,400 frames (19,897,920 Ethernet bytes).
Of 480 final receipt hops, 112 had no arrival, 136 were refused and
232 produced a receipt event. All 160 second deliveries of X were
classified DUPLICATE. The application appended exactly 320 blocks
in memory, one per explicit ID, and the recipient journals agreed.
Expiry itself never triggered a transmission. The single X retry
retained its original ID, bytes and deadline.

A separate context of this assistant used only the task and events.
The [C99 implementation](settlement.c) built on Darwin arm64 with
Apple Clang 21.0.0. Its [first answer](settlement-first.txt) was
retained before comparison. All 2,312 rows (87,362 bytes) matched
both participant runs and the reader's separate reconstruction from
event prefixes. The C program assumes well-formed LF input, timestamps
fitting unsigned long long and the canonical decimal fields in the
exercise. It models only the sender's reporting interface.

| SHA-256 input | Value |
| --- | --- |
| First recording manifest | `6b1f66f4323d87d907447f964fbd16c9141453102c401d32957cd85b2d551681` |
| Repeat recording manifest | `afcbafe55f4465799db4b698754dbf3bf60cd8ebf513204adda023a7b69a7347` |
| Normalized public sends | `afbe4d825fc923a3811a47cb2524b0c0eceb6582f2266d72d180956d25d7707c` |
| Device events | `ce79d905e999cfb2edf50f27a2e0ff9b2f0f256165907c6632ddce20f14f7671` |
| Frozen answer | `451dea6ef000f3ba19cc3fdf9746fb35d0b69041427ff8fd13a58c1784e6b2b8` |

The [consistency checks](settlement_controls.py) on copies of case 59
detected changes to the installation time, write count, arrival time,
request label, active slot, timing label, frame count and file structure.

### Limits

The [client](settlement.py) uses a single ordered clock and two retained
records. It reads a verified phase from the local journal under the
same lock as the BCP core. The first and completion times depend on the
ordered callbacks. The journal stores the strongest phase and result
hash. It cannot recover those times after a restart. No crash, lost
application callback, interrupted write or unbounded queue was tested.
The in-memory append and the journal are separate operations. The
experiment makes no exactly-once guarantee across interruption.

This scheduled comparison deliberately delivers all DATA transmissions.
Its figures are not estimates of network loss or real registry delay.
The original 176 unconfirmed requests remain a separate observation.
The [signed-frame reader](settlement_wire.py) checks identities, packet
bindings, path selection and grants under declared observations. It
models plaintext and journal effects using test inputs. A capture alone
cannot prove the phase, actual write, clock or installation. One operator
performed all runs. External implementation and acceptance remain open.
