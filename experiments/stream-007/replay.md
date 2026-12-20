# STREAM-007 · Replaying an IXO3 opening and file recovery

This optional exercise uses six saved exchanges. Work offline from
[inputs.json](evidence/inputs.json) and the files below. Start each trial
with empty journals, sessions, grants and file state. All identities and
content are public lab fixtures. Keep recovered keys out of reports.
This replay has no score and requires no account or running service.

## Input inventory

Require schema `STREAM-007/replay/1`. Verify `fixture_sha256` over the
[ROUTE-003 fixture](../route-003/evidence/inputs.json) named by `fixture`
relative to the kit root. For each entry of `trials` verify `sha256` over
the entire `capture` relative to the directory containing `inputs.json`.
Use only the six paths below. The destination is node `3 − source`.

| Object bytes | Mode | Source 1 | Source 2 |
| ---: | --- | --- | --- |
| 40,961 | prefix7 | [a](evidence/a-40961-prefix7/control.pcap) | [b](evidence/b-40961-prefix7/control.pcap) |
| 40,961 | final | [a](evidence/a-40961-final/control.pcap) | [b](evidence/b-40961-final/control.pcap) |
| 1,000,000,000 | prefix7 | [a](evidence/a-1000000000-prefix7/control.pcap) | [b](evidence/b-1000000000-prefix7/control.pcap) |

Every PCAP covers the complete BCP exchange. The separate `samples`
arrays contain the bulk traffic. For each short trial they include every
ingress. For each large trial they cover only the batches starting at
0, 499,988,480, 499,998,720 and 999,997,440. Leave intervening ranges
unobserved even when the expected source bytes can be generated.

## Recover the two authorized lanes

1. Follow [ROUTE-003](../route-003/README.md#porting-the-replay-without-the-implementation)
   for the initial registry, node keys, interfaces and synthetic clock.
   Ignore its transfers, carrier changes and registry updates. Use
   [BCP 0.2](../../docs/proposals/bcp-0.2/README.md) on EtherType 0x88B5.
   Read classic little-endian Ethernet PCAP 2.4 with microsecond timestamps,
   snap length 65,535 and complete frames without FCS. Subtract `anchor_us`
   to obtain a tap time relative to trial start. For record i require that
   time between the previous receive time (initially zero) and
   `observed_us[i]`, inclusive. Both series increase strictly. Use
   `receiver[i]` even for broadcasts and use the observation time for BCP
   admission. All relative times are integer microseconds on the lab clock.
2. Verify 52 signed three-frame handshakes in total, followed by 68 signed
   advertisements per direction. Require twelve paths at each endpoint. Check each
   hop's peer, session, signature, sequence, policy and validity interval.
   For each `opens` entry in index order use `picked_us` to choose the
   cheapest permitted path, excluding lane 0's interior nodes for lane 1.
   Use `return_us` for the reverse selection following request delivery.
   Both packets use the synthetic UTC second at `picked_us` as issuance
   time and expire 60 seconds later.
3. Use **[IXO3](../stream-006/opening.md)** for both lanes. The next 28
   frames carry seven copies each of DATA, RECEIPT, DATA, RECEIPT in
   that order. Require ciphertext lengths 144, 154, 144 and 186 bytes.
   Verify each immutable packet and its forwarding path. Derive each
   context from the signed immutable DATA bytes. Decrypt the requests
   and receipts using the public endpoint fixture. Match the exact
   reverse sessions, both request identities, the empty phase 1 result
   and the phase 2 commitment to the ordered pair. Reject a swapped
   pair, mixed trials or IXO2. Release the common length, SHA-256 and
   four lane keys only after both checks. Compare the length with
   `total`. Use the authenticated manifest for file delivery.
4. For each `renewals` entry consume fourteen fresh signed advertisements
   on lane `index`, seven from destination toward source and seven back.
   At `end_us` check authorization in both directions on that lane for
   the IXO3 sizes and for bulk DATA and ACK ciphertexts up to 1,308
   and 60 bytes respectively. Apply the
   [STREAM-002 grant rules](../stream-002/README.md#opening-and-renewal).
   The checks take less than 500,000 µs. A grant covers
   `end_us <= t < start_us + 4500000`. Require continuous coverage on
   extension. Count only completed checks at each ingress, even if a
   later renewal is in progress. Stop renewing lane 0 after
   `kill_confirmed_us`. Require exactly 320 + 14 × number of grants
   control records.

## Replay the retained bulk traffic

Each key in `samples` is a decimal receiving node ID. Read each node's
array in order. Entries supply a receive time `us` and a padded Base64
Ethernet frame `raw` without FCS. Follow the
[IXB2 layout and key derivation](../stream-002/README.md#bulk-frame)
with the recovered IXO3 contexts, sessions and keys. Check the directed
link HMAC, headers, grant, unchanged sealed bytes across hops, nonce
uniqueness per endpoint key and authenticated plaintext. A relayed copy
does not start a new nonce. Check causality along each hop while allowing
chunks of the same batch to overlap in flight.

Use the [STREAM-003 recovery rules](../stream-003/README.md#replay-contract)
with chunks of 1,280 bytes in batches of up to 10,240. Set the retry
start B to `floor(total / 20480) × 10240` for `prefix7` or
`floor((total − 1) / 10240) × 10240` for `final`. For lane base D
(0 on the primary, B on the alternate), expect DATA sequence
`1 + (offset − D) / 1280` and ACK sequence `1 + (first − D) / 10240`.
This accounts for skipped batches in the large recordings.

- In `prefix7` the first seven chunks of batch B reach the receiver.
  The eighth stops at the ingress to node 7. Expect no primary ACK for B.
- In `final` the full last batch reaches the receiver. Its primary
  digest ACK stops at the ingress to node 7 on the reverse path.
- In both modes require fresh encryption of the full batch on lane 1.
  Compare the retained prefix without rewriting it. Acknowledge only
  a complete matching batch. Continue exclusively on lane 1. Check
  the last ACK's digest against the opening and consume every sample.

For `sender_us`, measure from `attempt`, before sealing the interrupted
batch. Check `attempt <= kill_confirmed_us <= retry <= recovered`
against the observed ingresses. The sender starts its retry no earlier
than 1,000,000 µs after the attempt in `prefix7` or 5,000,000 µs in
`final`. It must authenticate the replacement ACK strictly before
2,000,000 or 7,000,000 µs respectively from that same attempt, while
the alternate grant is live.

Reconstruct each short file from delivered bytes and check its full
length and SHA-256. For a separate source comparison in **both**
directions, use the 16 bytes 00 through 0f in ascending order. For
each sampled batch start F, take `min(10240, total − F)` bytes of
SHAKE256 over those 16 bytes followed by F as four big-endian bytes.
Compare only observed ranges. The receiver needs no generator seed.

Preserve the first observations and differences by trial. Report control
and sampled frame counts, grant intervals, the interrupted position,
duplicate bytes compared, recovery times and distinct received ranges.
Separate reconstructed short-file digests from advertised large-file
digests. The records alone cannot prove the process exit, local grant
installation times, disk writes or unsampled bytes. These exchanges
came from a single lab operator.
