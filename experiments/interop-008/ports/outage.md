# INTEROP-008 · Interrupted forwarding

Use the [wire and file replay](replay.md) and [Linux counter checks](ethernet.md)
with the four captures listed below. This third exercise uses different
labels, a different interruption point and its own expected frame counts.
Start with the [attempt log](outage/attempts.jsonl). Record your observations
before comparing them to the [summary](outage/results.json) and
[interface counters](outage/links.json). No software, network or secret
from an operator is required to review these synthetic captures.

## What changes on the wire

The program handling relay 7 on the primary path was stopped during
one forwarding operation per trial. Apply the same two transfer schedules
as before. This time one group ends **at node 7**. Count the entering
frame. There is no outgoing frame from that node in this group. Do not
fill in missing edges. Every other group still has seven frames.
The final ACK travels in reverse.

| Capture | Group that ends at 7 | Last edge | Frames in that group | All frames | Ethernet bytes |
| --- | --- | --- | ---: | ---: | ---: |
| [Python DATA](outage/python-prefix7.pcap) | DATA 24 | 13 → 7 | 4 | 319 | 398,813 |
| [Python ACK](outage/python-final.pcap) | ACK 5 | 4 → 7 | 3 | 276 | 325,142 |
| [Go DATA](outage/go-prefix7.pcap) | DATA 24 | 4 → 7 | 3 | 318 | 397,395 |
| [Go ACK](outage/go-final.pcap) | ACK 5 | 13 → 7 | 4 | 277 | 325,312 |

Group numbers start at one separately for DATA and ACK on the primary
path. The DATA interruption occurs at byte 29,440 of the file, after
seven chunks of this batch have reached the receiver. The ACK
interruption occurs at cumulative offset 40,961 after the receiver
issued its first digest ACK. Verify authentication, the source range
or digest and preservation of the sealed record over all available
edges of the interrupted group. Require no further traffic on lane 0.
The next frame starts a complete repeated batch on lane 1 under the
original deadline. Require the accepted ACK count, comparison length
and reconstructed file to match the first two exercises.

## Correlate reports and counters

Compute SHA-256 over the final frame of the shortened group, from the
Ethernet destination through the link authenticator, without the PCAP
header. In the corresponding `outage` object require this lowercase hex
value in `input_sha256`, `node` 7, `signal` 9, `side` 0 for DATA or 1
for ACK, the expected `offset` and the zero-based hop in `ingress_hop`.
This binds the reported intervention to one captured input. A capture
cannot identify the process or establish its exit status by itself.

Require schema `INTEROP-008/outage/1` for the link report. Across
the four trials, 168 complete and four shortened groups account for
1,190 TX frames and 1,446,662 TX bytes with equal RX totals. Match every
interface separately. No kernel drops are expected because the next
frame was never sent. All 52 virtual links remain up during the trials.
The supervisor supplies the retry event, clock and grants. This exercise
does not measure autonomous detection or physical link failure. Record
these unscored observations separately from the other captures.
