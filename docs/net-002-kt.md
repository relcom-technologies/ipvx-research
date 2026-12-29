# NET-002 K–T · service recovery, policy and transport

Follow-up to [NET-002 A–J](net-002-vps.md). The [measurement set](../data/net-002-kt.json)
contains the checked counters, digests and resource observations. One team operated
the Prague endpoint A, French relay R and German endpoint B. IPvX chose between
A–B and A–R–B. Adjacent peers used mutually authenticated TLS 1.3 over TCP/IPv4.
All files, identities and registry observations were synthetic. No external
participant, public chain, power failure, physical link or native boot was tested.

## Outcomes on 28 December 2026 UTC

| Trial | Intervention and observation |
| --- | --- |
| K | A lost its direct link after 96 confirmations and rebooted. B restarted its worker with a partial write in block 97. It checked the saved 173 bytes and appended 339 on retry. The other 161 confirmations came via R. The observed gap at A was 26.873 s across boot epochs. |
| L | With block 97 pending, R rebooted. A and B used their direct session for 48 blocks. We then deliberately closed that link to verify the returning relay. R carried 209 confirmed blocks overall. The first transition took 3.356 s between receipts, the longest gap was 28.697 s. |
| M | Five segments alternated between direct and relayed transfer. At four confirmed boundaries the three workers each started a replacement from disk. Thirteen sessions, 161 direct and 96 relayed confirmations. These were supervised replacements at known boundaries. |
| N | Both directions were withdrawn in a model during transfer. An already sent block reached B and was refused, with no change to 96 deliveries. B logged the refusal 77.637 ms after logging installation of the withdrawal. A also refused a new send over the established session. |
| O | During the receiver's offline window A and R installed the withdrawal. B reopened its journal, applied the new view and refused both neighbor gates. Restoring the previous grant failed with STATE_CONFLICT. The prefix remained 49,152 bytes. |
| P | Withdrawal was followed by a fresh version with three replacement signing keys and new epochs. Every participant refused its old key, then established new sessions. All 257 confirmations passed through R. |
| S | Above TCP, R delayed one block, withheld another, duplicated a frame and swapped a pair. The delayed receipt took 401.606 ms. A retried once, B rejected the duplicate with SESSION_REPLAY and a bounded two-frame buffer restored order before validation. |

K, L, M, P and S each used a different 131,109-byte file. All five final disk
readbacks matched their sources byte for byte and by SHA-256, with 257 logical
deliveries and 257 bound receipts apiece. N and O deliberately stopped at an
equal prefix. The offline checks compare directional frame streams at both ends,
verify signatures, session and message bindings, and check storage and boot
evidence. The tests include altered-record controls. These single observations do
not establish a timing guarantee or exactly-once behavior for arbitrary applications.
N measures a local model event, excluding registry submission, finality and propagation.

## Q and R · bulk measurements

We used the experimental STREAM-002 IXB2 format for these two trials. It has
provisioned per-path data, receipt and link keys. The relay has no endpoint
payload keys. This format and the small-block BCP runtime above have different
costs and trust inputs. The comparison used the same A–R–B path, TLS and
length framing, batch sizes, application acknowledgements, file verification and
synthetic source within each pair. The control omitted IXB2. It ran first.
The sender measured from transfer start through the final verified reply.
The receiver flushed and reread the file, verified its digest and compared the
bytes with the deterministic source. Durations include these checks.

| Q, decimal bytes | TLS control, Mbit/s | IXB2, Mbit/s | IXB2 seconds | IXB2 bytes per link |
| ---: | ---: | ---: | ---: | ---: |
| 1,000,000 | 37.94 | 33.62 | 0.238 | 1,123,232 |
| 10,000,000 | 97.48 | 87.79 | 0.911 | 11,230,632 |
| 100,000,000 | 91.49 | 110.27 | 7.255 | 112,304,772 |
| 1,000,000,000 | 117.95 | 109.83 | 72.838 | 1,123,047,012 |

Each complete batch had eight 1,280-byte chunks. The window held at most
128 batches. Per-link totals include the two-byte length prefix, DATA and ACK,
excluding TLS, TCP, IP and retransmissions by the carrier. At a billion bytes
the IXB2 count was 781,250 DATA and 97,657 ACK per link, 12.30% over useful
bytes. Process CPU seconds at A/R/B were 10.71/28.61/35.99 with IXB2 and
7.17/13.04/24.79 in the control. The largest reported IXB2 process peak RSS
was 19,992 KiB. Memory figures exclude host page cache.

R ran two concurrent 100,000,000-byte transfers. With IXB2, A to B reached
84.54 Mbit/s and B to A reached 84.21 Mbit/s. Controls measured 96.56 and
88.27 Mbit/s. Both directions overlapped and passed all four progress marks.
There was one sample per condition. The 100 MB ordering reversed at 1 GB.
These measurements give no general speed advantage or fairness guarantee.

## Stopped attempts and scope

K initially stopped on a missing live route and a coordinator deadline.
We shortened the interval between route updates, paced control frames and
used a WAL with full synchronization. A German guest reboot exposed a
handshake timeout while R waited for its other peer. R now answers an
initiator immediately. One preflight also stopped on a guest startup error.
The successful case used an A reboot and a B worker restart. It leaves the
full B-reboot combination open. An initial M retry lost the TLS connection
while accepting a returning peer. Two Q preflights stopped before transfer
while checking a protected file. Failed attempts are excluded from successful
counters. No guest network settings were changed to produce a pass.

## T · endurance

A separate short control on all three guests completed 12 exchanges in
each direction, two direct-link interruptions and one session renewal per
peer. It does not count towards the 1, 6, 24 and 72 hour stages. Endurance
is pending.

The first long attempt stopped at the renewal following 1,920 exchanges
in each direction. R rejected CONFIRM at the HELLO check. A local delay
could reproduce that outcome. The harness now permits one fresh handshake
on a verified expiry. Separate test acknowledgements inside TLS are
excluded from IPvX counters. No acceptance rule or handshake deadline changed.

The second attempt completed the 1 h and 6 h stages. The last common
checkpoint recorded 3,144 exchanges per direction, 210 via R, 105 interruptions
and 523 renewals. During the 24 h stage B timed out waiting for an announcement,
then R timed out and A rejected expired route information. The test loop was
waiting for neighbours in sequence before path selection. Pausing A locally
after reading an announcement reproduced the order of errors. The initiating
delay on the three sites remains unassigned.

For the third attempt the restored carrier uses the same 18-second read
timeout as the initial connection. SQLite uses a write-ahead log with full
synchronization. The harness times storage, message processing and channel
operations separately. Locally a pause of 8.6 s passed on the updated harness.
A pause of 39 s still caused rejection of expired state. The new attempt
started on 29 December 2026 at 11:19:30 UTC. No time from earlier attempts
counts towards it.

## Internet-Draft review

These are project observations for the [draft catalogue](https://ipvx.org/rfcs.en.html#internet-draft).
Architecture and Routing should distinguish a live carrier from fresh route
information and require independent progress of adjacent handshakes.
Transport should specify durable offsets, receipt binding, partial writes and
reordering limits separately for each profile. Identity and Transit Authorization
should require a fresh policy check before recovery and explicit treatment of
key epochs. Interoperability should report local refusal time separately from
registry-wide latency, preserve failed attempts and include the largest
inter-receipt gap. This note does not revise any posted Internet-Draft.
