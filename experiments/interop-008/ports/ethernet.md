# INTEROP-008 · Check the Linux link counters

Use the [framed replay procedure](replay.md) a second time with the
four captures **in this directory's Ethernet set** and its own public
labels. It is an optional additional check. All files contain synthetic
traffic with public test keys. No network, private key or vendor service
is needed. No extra points are awarded.

| Sender | Withheld after last link | Complete capture |
| --- | --- | --- |
| Python | Eighth chunk at byte 29,440 | [322 frames](ethernet/python-prefix7.pcap) |
| Python | First final ACK | [280 frames](ethernet/python-final.pcap) |
| Go | Eighth chunk at byte 29,440 | [322 frames](ethernet/go-prefix7.pcap) |
| Go | First final ACK | [280 frames](ethernet/go-final.pcap) |

Check [attempts.jsonl](ethernet/attempts.jsonl) in this order, exactly
one JSON object per line. Each `sender`, `fault` and `label` must match
[results.json](ethernet/results.json). Labels must be unique. Check each
PCAP hash against that file and the matching entry in
[links.json](ethernet/links.json). Compare the first and second sets.
Labels, nonces and PCAP hashes change. The two file digests, group counts,
edge counts, compared bytes, ACK totals and Ethernet byte counts must agree.

## Reconstruct the interface inventory

For each base b in {3, 23} and each j from 0 to 5 inclusive, let
q = floor(j / 2). Take the path in this order.

1. Node 1
2. b
3. b + 1 + q
4. b + 4 + j
5. b + 10 + j
6. b + 16 + q
7. b + 19
8. Node 2

Take the union of adjacent pairs in both directions. Each ordered pair
(a, b) names one Linux interface `r{a}p{b}` with decimal node numbers,
for example `r1p3`. There are 104 interfaces on 52 virtual links.
Only the two paths with j = 0 carry traffic. Reverse each path for a
transfer from node 2 and reverse it again for its ACK.

## Reconcile each trial

Start all interface counters at zero for each capture. Derive a and b
from the last bytes of the source and destination Ethernet addresses
respectively. For each frame of N captured bytes add one TX packet and
N TX bytes at (a, b). Add one RX packet and N RX bytes at (b, a). Include
even the withheld frame. Exclude PCAP headers. Use these six columns
in order for every `link_deltas` array.

| Index | Counter |
| ---: | --- |
| 0 | TX packets |
| 1 | TX bytes |
| 2 | RX packets |
| 3 | RX bytes |
| 4 | TX drops |
| 5 | RX drops |

Require zero drops, 28 active interfaces per trial, all other entries
zero and six zeros in `loopback_delta`. Compare every column individually.
Each of the TX and RX totals must equal 1,204 frames and 1,457,778 bytes
across the four trials. Do not count a tap as another transmission.

The schema is `INTEROP-008/veth/1`. Per-case `elapsed_us` includes
socket setup and checks. The overall duration includes creation and
removal of the links. It must cover the four trials and fit within
100,000,000 microseconds. The PCAP timestamps still use the scripted
clock. The binary hashes, measured elapsed times, flags for isolation
and cleanup, delivery decisions and storage remain observations reported
by one operator. Replaying a capture can test consistency with those
statements but cannot establish their provenance.
