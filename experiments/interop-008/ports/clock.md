# INTEROP-008 · Check the sender's retry clock

When could the sender repeat a batch after a missing ACK? Check both
ends of the retry window, then compare the sender's account with the
frames an observer recorded. This optional replay is offline and unscored.
Use only the public fixtures, captures and reports in this exercise.

## Match the inputs

Start with the [attempt log](clock/attempts.jsonl). Use its labels in
order. Verify the [wire format and files](replay.md) and apply the
[relay 7 interruption rules](outage.md) including the shortened group,
last frame hash and expected counts. Replace the scripted times and
grant schedule in those instructions with the rules below.

| Capture | Interrupted group on lane 0 | Batch start in bytes | Frames | Ethernet bytes |
| --- | --- | ---: | ---: | ---: |
| [Python DATA](clock/python-prefix7.pcap) | DATA 24 | 20,480 | 319 | 398,813 |
| [Python ACK](clock/python-final.pcap) | ACK 5 | 40,960 | 276 | 325,142 |
| [Go DATA](clock/go-prefix7.pcap) | DATA 24 | 20,480 | 318 | 397,395 |
| [Go ACK](clock/go-final.pcap) | ACK 5 | 40,960 | 277 | 325,312 |

Each frame with hop zero starts a group. Include the group ending at
node 7 in the count. Require no later frame on lane 0. Check the
original offsets, the seven retained chunks or final byte compared
on retry, and the digest of each reconstructed file. Preserve these
observations before comparing the [results](clock/results.json).
Match each sender, fault and label to the log. Verify the SHA-256 of
each capture in both reports and reconcile the [Linux counters](clock/links.json)
using the [interface inventory](ethernet.md). Use schema
`INTEROP-008/clock/1` and expect 1,190 frames and 1,446,662 bytes
for TX and again for RX across the four trials.

## Reconstruct the sender's decisions

All times are integer microseconds. The sender starts its monotonic
clock on receipt of the start command. The observer starts its own
clock just before sending that command. In each result, `timing.events`
lists the sender's `op`, its local time `at` and the observer's time
`seen` on reading the event. Require both sequences to be nondecreasing
and 0 ≤ seen − at ≤ 150,000 for every event.

1. Expect six `batch` events. Start on `lane` 0 with `first` 0. Advance
   by 10,240 bytes after each accepted ACK. Repeat the interrupted
   batch once on lane 1, then stay on lane 1.
2. Derive each `deadline` from the sender time S at the **first** send
   of that batch. Use the table below. Require the retry time to be
   at least the initial deadline and strictly before the retry deadline.
3. Expect an `accepted` event after every attempt except the interrupted
   one. Require `at` strictly before that attempt's deadline and the
   active grant expiry. Match `end` to the cumulative ACK offset and
   `digest` to the empty string until the final ACK, then to the file's
   lowercase SHA-256. Expect five acceptances and no further event.

| Batch | Initial deadline | Retry deadline |
| --- | ---: | ---: |
| Intermediate | S + 1,000,000 | S + 2,000,000 |
| Final | S + 5,000,000 | S + 7,000,000 |

Both lanes initially expire at 4,000,000. Every send must precede its
lane's expiry. For DATA loss require `timing.renewed` to be null and
no grant event. For final ACK loss require one `granted` event between
the interrupted batch and its retry, with `lane` 1 and `until` 6,700,000.
Require `at` before the old expiry and `until − at` at most 4,500,000.
Only lane 1 gains time. Its sequence numbers and the deadline stay
unchanged. Lane 0 may expire before the retry.

## Check observer times

Use the smallest observed `seen − at` plus one microsecond for rounding
as an upper bound D on the difference between clock origins. Use D
only when comparing clocks. Sender deadlines remain exclusive.

- Convert each PCAP timestamp to elapsed observer microseconds as
  1,000,000 × seconds + microseconds. Require a fractional field below
  1,000,000 and nondecreasing times. Each ingress must come strictly
  after its batch's `seen` and before its lane expires. For a successful
  attempt it must also precede the acceptance's `seen` and be no later
  than the acceptance's `at` + D.
- For the interrupted attempt, require every ingress before
  `timing.stopped`, the reported confirmation of the process exit.
  That confirmation must precede the initial deadline + D, the primary
  grant expiry, the retry's `seen` and the retry's `at` + D.
- For final ACK loss, require the renewal request `timing.renewed`
  after the stop, at or after 2,500,000 and before 4,000,000. It must
  precede the grant's `seen` and be no later than its `at` + D.
- Require `timing.finished` after the last `seen`, at most 10,000,000
  and within the corresponding Linux trial's `elapsed_us`.

Record discrepancies separately for each clock and each capture.
Agreement checks the consistency of one lab's reports. A capture
cannot identify who triggered the retry, confirm a process exit,
measure physical link latency or establish independent operation.
