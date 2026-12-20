# STREAM-012 · Reconstruct a transfer from both endpoint clocks

Can a receiver finish comparing a retry after the old six-second cutoff
while the sender still has time to accept its ACK? Reconstruct each
exchange offline. The clocks contain no operation names or payloads.
Derive those from the captures and the rules below.

## Inputs

Read [inputs.json](evidence/inputs.json) as UTF-8 JSON. Require unique
field names, schema `STREAM-012/replay/1` and six `trials`. Match
`sender` and `case` in table order, left to right within each row.
Reset all state per trial. Each `label` is a distinct 16-byte value
in lowercase hex. Resolve `capture` beside the index and require the
listed file, under 500,000 bytes. Verify `sha256` over the entire PCAP.

| Sender | prefix7 | final | delayed |
| --- | --- | --- | --- |
| python (node 2) | [DATA](evidence/python-prefix7.pcap) | [ACK](evidence/python-final.pcap) | [Held retry](evidence/python-delayed.pcap) |
| go (node 1) | [DATA](evidence/go-prefix7.pcap) | [ACK](evidence/go-final.pcap) | [Held retry](evidence/go-delayed.pcap) |

Use the [public port fixtures and wire checks](../interop-008/ports/replay.md)
for paths, key derivation, file generation and IXB2 authentication.
Use this exercise's labels, interruptions, clocks and grants throughout.
The records come from local pipes with a simulated link at every hop.
No network, reference program or wall-clock wait is needed.

## Recover the attempts

Generate the 40,961-byte object for `sender`. Start on lane 0 and send
batches of up to 10,240 bytes in 1,280-byte chunks. A group begins at
hop 0 and normally ends at hop 6. Verify every frame, including the last
ingress of an interrupted group. Require one cumulative ACK group per
complete batch, carrying the file digest only at the end of the file.

- In `prefix7`, stop the primary DATA group at offset 29,440 on ingress
  to node 7. The incomplete batch earns no ACK.
- In `final` and `delayed`, stop the primary digest ACK on ingress to
  node 7. The last DATA has already reached the receiver.

Require no further primary traffic. Repeat the interrupted batch from
its start on lane 1, then continue there. Advance sender progress only
on an accepted ACK. Consume all frames and both timelines exactly once.

## Align the clocks

Use nonnegative integer microseconds. The observer starts before
signalling the receiver and sender. Each endpoint starts on consuming
its own signal. PCAP times (seconds × 1,000,000 plus microseconds),
`sent`, `seen` and all `*_us` fields use the observer clock. Require
nondecreasing PCAP times and microsecond fields below 1,000,000.

Each `sender_clock` row is `[at, seen]`. Each `receiver_clock` row is
`[sent, at, seen]`. For each endpoint separately require nondecreasing
local decision times `at` and observer read times `seen`. With
T = 150,000 require 0 ≤ seen − at ≤ T. Compute the offset bound
D = min(seen − at) + 1 over that endpoint's timestamped replies.
The extra microsecond allows for rounding. Only use D across clocks.
All grant and ACK deadlines remain exclusive.

## Read the sender rows

Consume a batch row per attempt, followed by acceptance except on the
interrupted attempt. After interruption consume one grant row before the
retry in both final ACK cases. In `prefix7` omit that row and require
`renewed_us` to be null.

Use the [sender rules](../interop-009/sender.md) and
[elapsed timing bounds](../interop-008/ports/clock.md). Both grants
initially end at 4,000,000. From each batch's first send time `at`, wait
1,000,000 before an intermediate retry or 5,000,000 before a final retry.
Accept the original ACK before that wait ends. Retry and accept its ACK
before 2,000,000 or 7,000,000 respectively from the **original** send.
Check the active grant at send and again at acceptance after validating
the ACK and any digest.

- Every ingress must follow its batch's `seen` strictly and precede the
  lane expiry. For a successful attempt also require ingress before
  acceptance `seen` and no later than acceptance `at` + sender D.
- Interrupted ingress must precede `stopped_us`. Require this reported
  stop before primary expiry, initial ACK deadline + sender D, retry
  `seen` and retry `at` + sender D.
- In final ACK cases require `renewed_us` after the stop and
  2,500,000 ≤ `renewed_us` ≤ 2,500,000 + T. Extend only lane 1 to 6,700,000 at both
  ends. Each local grant decision must precede the old expiry and be
  within 4,500,000 of the new one. Require renewal dispatch before
  sender grant `seen` and no later than grant `at` + sender D.
- Require last sender `seen` < `finished_us` ≤ 10,000,000.

## Read the receiver rows

Consume one DATA row per DATA group reaching hop 6. Apply the
[receiver rules](../interop-008/client.md). Compare repeated bytes
without rewriting them. Track the comparison cursor and stored length
separately. The following group starts with the issued ACK if a batch
completed. Require receiver `seen` no later than that next group's
first ingress. DATA and grant rows have a command time `sent` between
the preceding `seen` (initially zero) and this row's `seen`. Require
`sent` ≤ `at` + receiver D. Other rows have null `sent`.

1. Except for the delay below, require last DATA ingress ≤ `sent` ≤
   last DATA ingress + T. Require the receiving lane live at `at`.
2. After final DATA on lane 0 consume a sealed row before routing the
   primary ACK. Its `at` is A, sampled after submission, below 200,000.
   Its `seen` is B. Apply the [fixed window](../stream-008/final-ack.md).
   Next consume the receiver grant row with `sent` = `renewed_us`.
   Its `seen` must be no later than both sender grant `seen` and sender
   grant `at` + sender D.
3. In `delayed` the alternate DATA reaches hop 6 before B + 6,000,000.
   The observer holds it until B + 6,200,000 and dispatches it within
   T thereafter. Require replacement DATA `at` − A strictly above
   6,000,000 in `delayed` and strictly below it in `final`. Both decisions
   must precede A + 7,000,000 and lane 1 expiry. In `prefix7` there
   is no primary seal or renewal.
4. After final DATA on lane 1 consume a close row before the applicable
   limits, then a done row with null `at`. Require done `seen` ≤
   `exit_us` ≤ done `seen` + T. The final alternate ACK's first ingress
   must be at or after `exit_us`.

## Record your first answers

For each trial return the input hash, interrupted hop and offset, frame
and Ethernet byte counts, unique and compared bytes, file SHA-256,
retry and acceptance intervals from the interrupted send, and replacement
decision time relative to A where applicable. List discrepancies and
omissions. Save these answers before comparison. This exercise is
unscored. Traffic alone cannot prove process exits, disk writes, the
cause of a retry or operation by separate providers.
