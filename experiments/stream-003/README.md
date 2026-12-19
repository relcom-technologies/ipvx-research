# STREAM-003 · Recovery across two endpoint implementations

## Question and scope

Can a Go endpoint and a separately written Python endpoint complete the
same stream after partial delivery, a lost intermediate acknowledgement,
or a lost acknowledgement of a verified file? The Python endpoint uses
the public [STREAM-002 wire contract](../stream-002/README.md) and a
local process interface, without reading the first endpoint's code.
Both programs are authored within one assistant team and share one
trusted control driver. This is a mixed-language measurement under one
operator. It cannot certify independent implementations.

## Procedure fixed before measurements

Use the STREAM-002 lab, synthetic checkpoint, 42 logical nodes, 52 veth
pairs, 52 BCP 0.2 sessions, twelve routes, two seven-hop openings, fresh
keys and renewed authorizations. Keep the 14 separate processes. Node 1
uses Go and node 2 uses Python. All bulk relays use Go. The endpoints
receive no failure flag, offset, process status or retry command. The
worker on node 7 is the only worker given the injection mode. Keep the
two original channel contexts. Every retry uses fresh encryption on the
other channel, with its own sequence numbers and keys. No chain writes.

Test 40,961 bytes first. In the following order test sources 1 then 2
for each row. Then test 1,000,000,000 bytes for source 1 with `prefix7`
and source 2 with `final`. Both large transfers must first pass the full
short matrix. Require the exact SHA-256 of bytes i modulo 251 after
synchronization and reopening, a final ACK containing that digest and
a separate hash of the reopened file after endpoint exit. Keep all
failures. Stop the series at the first discrepancy and record a revised
procedure before repeating a failed trial.

| Mode | Position | Relay action | Chunks compared without rewriting |
| --- | --- | --- | ---: |
| prefix1 | Middle batch | Forward one DATA, hold seven | 1 |
| prefix4 | Middle batch | Forward four DATA, hold four | 4 |
| prefix7 | Middle batch | Forward seven DATA, hold one | 7 |
| ack | Middle batch | Forward every DATA, hold its ACK | 8 |
| final | Last batch | Forward every DATA, hold the digest ACK | 1 short, 2 large |

The middle position is floor(total / 20480) × 10240. The final position
is floor((total − 1) / 10240) × 10240. Confirm SIGKILL of the relay while
the specified frames remain held. Leave all links up. Stop renewing
the primary after the kill. The sender waits one second from the first
attempt, or five seconds for a final ACK to allow full file verification.
Only after timeout send that entire batch again on the disjoint path,
once. Require an authenticated replacement ACK within two seconds of the
original attempt for an intermediate batch or seven seconds for a final
batch. Continue on the backup. Hold the receiver open for six seconds
after a primary final ACK to handle a lost reply. No further retry.

On the first backup DATA allow only a complete batch starting at the
beginning of an interrupted batch, the next boundary when no part has
arrived, or the start of the most recently completed batch if its ACK
was lost. Compare previously accepted bytes against the file at the
same positions. Reject any discrepancy, gap, older replay, invalid
sequence, mixed batch, return to the primary, expired permission or
invalid record. Never acknowledge a partial retry. Check these rules
locally as well as over actual private Ethernet.

Retain the complete control capture, every short bulk ingress and the
same boundary samples as STREAM-002 for the large files. Compare counts
and byte totals to Linux for every interface, require zero reported drops
and matching send and receive digests per directed link. Independently
check the received prefix, file frontier before the switch, duplicates,
ACK coverage, actual sender timestamps and the retry position. Publish
the sender times with the portable input schedule. A large recording
cannot establish every payload byte independently.

Use one fresh Linux ARM64 container per case, no external network, no
host mounts, no credentials, read-only root, at most four CPUs, 2560 MiB
memory, 192 tasks, 1400 MiB temporary filesystems and 220 seconds.
Retain the STREAM-002 namespace, privilege drop and cleanup requirements.
This experiment covers one failure with ordered per-link delivery and
one batch outstanding. It excludes general reordering, congestion,
malicious storage, untrusted key provisioning and crash recovery of the
endpoints themselves.
