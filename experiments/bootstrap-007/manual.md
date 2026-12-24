# BOOTSTRAP-007 · Public assembly exercise 1

Implement the public assembler from these pages and the supplied public
requests. No private keys, vendor program, account, internet connection
or blockchain is needed. Use a standard Ed25519 verifier and SHA-256.
All identities and data are fixtures. The two test seconds are trusted
inputs. No statement in this exercise establishes real-world finality,
operator independence or a preferred production network.

## Files and task

Check the unsigned inventory. `requests.json` is UTF-8 JSON with
schema `BOOTSTRAP-007/requests/1` and an array `cases`. Every row is
a fresh test, with no state shared across cases. Binary strings use
lowercase hex. `id` and `source` are integer numbers. The assembler
receives `local` (trusted IXP3 bytes), `source` (1 or 2), `enroll`
and `votes`. The latter two are untrusted bytes. Validate everything.
On any failure return REJECT with empty strings for **all** digests.

Fill `answer-template.json` as `answers.json` using the supplied schema,
exact SHA-256 of requests.json including its final newline, and the same
IDs in order. A successful answer has code ACCEPT. Use 64 lowercase
hexadecimal digits per digest. `initial` and `final` are the two
checkpoint identities. `capture` is the SHA-256 of the entire PCAP
specified below. Include no extra fields, duplicate keys, comments or
private data. Limit the UTF-8 submission to 65,536 bytes. Preserve the
first submission before looking at any other solution. Compare data
only. Do not send programs to a reviewer.

## Exact bytes

All integers are unsigned big-endian unless explicitly noted. H means
SHA-256, || means concatenation. Quoted labels denote exact ASCII,
and 0xNN means a single byte. No whitespace or terminating zero is
implicit. Slice ends are exclusive. All lengths are in octets.

Local pins are exactly `"IXP3" || network[32] || registry[20] ||
witness_public_keys[128] || device_pins[128]`. The network and
registry must each contain a nonzero byte. The eight 32-byte entries
following them must be distinct and nonzero. Slots 1..4 are in
ascending order within each group. Compute

```text
profile = H("IPvX/BOOTSTRAP-003/profile" || 0x00 || local[4:184])
start   = H("IPvX/BOOTSTRAP-003/start" || 0x00 || profile || local[184:312])
```

All Ethernet frames have a 14-byte header without tags. It consists of
destination MAC, source MAC, then 0x88 0xb5. MACs are hex
`02 01 00 00 00 SS` where SS is one slot byte. The issuer is 5.

`enroll` is exactly four frame pairs in device slot order 1, 2, 3, 4.
Each challenge is 83 bytes from 5 to that slot, each reply 211 bytes
from that slot to 5. Require the exact frame data below after the header.
All four challenges must be nonzero and mutually distinct. Require
the same slot, profile and challenge in each reply as its question.
The twelve public keys across both roles must be distinct and nonzero.

```text
IXQ2 payload = "IXQ2" || slot[1] || profile[32] || challenge[32]
unsigned = "IXE2" || slot[1] || profile[32] || challenge[32] || signing[32] || encryption[32]
IXE2 payload = unsigned || signature[64]
device_pin = H(signing || encryption)
signed input = "IPvX/BOOTSTRAP-002/enroll" || 0x00 || unsigned
```

Match the pin for each slot and verify the Ed25519 signature with the
signing key over that signed input. The public encryption key is X25519.
Keep the four 64-byte pairs in slot order as `pairs`.

## Fixed device registry

Replace ROWS in this exact ASCII template with four arrays inside
a JSON array, in slot order. Each inner array holds two quoted 64-character
lowercase hexadecimal strings, signing then encryption key. W is `null`
at height 1. At height 2 it is `[1,2]` for source 1 or `[2,1]` for
source 2. Use no spaces or final newline. The state commitment at each
height is H of those bytes.

```text
{"allowed":[[1,3,2],[1,4,2],[2,3,1],[2,4,1]],"links":[[1,3,1],[3,2,1],[2,4,2],[4,1,2]],"registrations":ROWS,"schema":"STACK-001","withdrawn":W}
```

## Name root and proofs

There are exactly two entries, unchanged between heights. Use ASCII
`one.lab` for node 1 and `two.lab` for node 2. Encode each node
number as a 32-byte integer N. The corresponding owner's account
is the first 20 bytes of H("STACK-001/test owner" || N).

```text
record = 1[8] || 2000000000[8] || 2000000300[8] || N || owner[20] || 1[8]
K = H("IPvX/NAME-001/key" || 0x00 || profile || registry || name)
leaf = H(0x00 || K || record)
empty[0] = H(0x02)
parent(L,R) = H(0x01 || L || R)
empty[i+1] = parent(empty[i], empty[i])
```

Build the 256-level binary tree from these two distinct occupied
leaves. Use bit i of K (bit zero is the least significant bit of the
last byte) when ascending from level i to i+1. A zero bit puts the
current branch on the left. Fill missing siblings with empty[i].
The two branches meet at the highest differing bit index d. At
that level each branch uses the other branch at level d as sibling.
Continue from their common parent up to level 256. The result is root.
The proof for each name is the exact 150-byte concatenation
`0x01 || 0x01 || (1 << d)[32] || record[84] || sibling_at_d[32]`.

## Public votes

Use height h=1 then h=2. The timestamp is 2000000000 then 2000000004.
The predecessor is start then identity of height 1.

```text
body = "IXB1" || profile || h[8] || timestamp[8] || predecessor[32] || state[32] || registry || root
message = "IPvX/BOOTSTRAP-001" || 0x00 || body
identity = H(message)
```

Require exactly three or four votes of 129 bytes each, in any order.
A vote is `slot[1] || signature_for_height_1[64] || signature_for_height_2[64]`.
Witness slots 1..4 must be distinct. Verify every Ed25519 signature
over the corresponding message with the locally selected public key
for that witness. Set bit (slot−1) in one byte for each participating
witness to form the mask. For each height append the mask to the
168-byte body, then that height's signatures in increasing slot order.
The resulting certificate is 361 or 425 octets.

## Output transcript

Write the classic little-endian Ethernet PCAP header given by hex
`d4c3b2a1020004000000000000000000ffff000001000000`. Each record
starts with four little-endian 32-bit integers. Use second 2000000000
for records 0..11 and 2000000004 for records 12..14, the zero-based
record index as microseconds, then the exact Ethernet frame length
twice. Append the frame without FCS. No missing or trailing bytes.

First write the eight individual enrollment frames. Then write four
frames at height 1 to slots 1, 2, 3 and 4 with selector 0. Finally
write three at height 2 to slots 4, (3 minus source), source with
selector equal to source. Each update goes from issuer 5 to the
indicated slot, with payload

```text
"IXU2" || slot[1] || selector[1] || certificate_length[2] || certificate ||
pairs[256] || proof_for_one.lab[150] || proof_for_two.lab[150]
```
