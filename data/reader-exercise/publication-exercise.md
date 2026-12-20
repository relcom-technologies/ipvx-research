# NET-001-L · Local signed state for a two-hop router

This is an offline interoperability exercise for the proposed NET-001-L
profile. The input is a transcript for **one** of three recipients of the
same local publication. It assumes a trusted local publisher, securely
provisioned context and key, working local clock, exclusive pipe, stable
marker while reading and an open writer. It conveys no network admission.
A real application must also check marker stability, clock movement while
processing, actual pipe availability, packet authenticity and expiry,
local link state, journal continuity and chain trust separately. Never use
this transcript tool as an online forwarding service.

## Transcript

Read one ASCII stream from stdin. One space between fields, LF after
each line. Binary fields are lowercase hex without prefixes. Natural
numbers written in decimal have no leading zero except 0. No blank lines.
A new setup resets all state. No results for setup lines.

```text
S key fingerprint n0 n1 n2 e0 e1 e2 e3 k0 k1
T key fingerprint n0 n1 n2 e0 e1 e2 e3 k0 k1
R tick wall marker record C
```

All setup fields after S or T are 32 bytes each. The public Ed25519 key,
binding fingerprint, three distinct node identifiers and six distinct
rule identifiers are preconfigured, in that exact selection order.
For S, node 1 is A, node 2 is B and node 3 is R, encoded as
32-byte unsigned big-endian integers. Their order in setup may vary.
The e entries are edges, k entries connections. The rule order may
also vary. For T, node 1 is A, node 2 is R and node 3 is B. In both
setups the forward path is A to R to B and the reverse is B to R to A.
Read through EOF. Each S or T starts a separate run and resets the
receiver, including its clock and any terminal error. Concatenate the
answers in order without separators between runs.

Each R is a new timed state request. Tick and wall are trusted monotonic
and UTC readings in nanoseconds from 0 to 4,000,000,000,000,000,000.
Use integer arithmetic and floor wall to seconds for UTC. For the
exercise both clock samples in each read are identical and the caller's
UTC matches. No new input record means a single dash. C is an
80-byte checkpoint to look up, possibly unknown, or a dash for the latest.
A dash for marker means publication in progress and no record consumed.
Otherwise it is the public key followed by a positive eight-byte sequence.
A stable unchanged marker carries no new record. A new marker advances
by exactly one record. Missing record at an advancing marker, extra
record at an unchanged marker or wrong marker key is terminal
STATE_UNAVAILABLE. A zero or regressing marker is terminal STATE_CONFLICT.
Larger advances are outside the transcript subset. The input grammar
is trusted, but parse failures must exit nonzero. Bound line length.

Write one ASCII line for every R and nothing else on stdout.

```text
state sequence forward reverse
```

Sequence is the last accepted integer, initially zero. State is ACCEPT
or a rejection code. On rejection use - for both paths. Otherwise
each path result is OK followed by a slash and the total decimal cost
(e.g. OK/2), KEY_REVOKED or POLICY_DENIED.

## Record

Fixed width integers are unsigned big-endian, sizes below are in bytes.
Use standard Ed25519 verification on the concatenation of

1. UTF-8 "IPvX NET-001-L three receivers v1" followed by byte zero,
2. SHA-256 of UTF-8 "IPvX NET-001-L local state v1" followed by byte
   zero, then fingerprint and all nine identifiers as raw bytes in setup
   order, all inside the hash,
3. the first 977 bytes of the 1041-byte record.

The last 64 bytes are the signature. Verify before decoding. A bad
signature is terminal STATE_UNAVAILABLE. The first 25 bytes are
sequence (8), probe start tick in ns (8), issue UTC in seconds (8)
and status (1). Require sequence equal to the last accepted sequence
plus one or stop with STATE_CONFLICT. The exercise only supplies
success records with status zero. Treat nonzero status as terminal
STATE_UNAVAILABLE for this subset. The remaining 952 signed bytes are
the snapshot in this order.

* Checkpoint (80) contains height (8), block hash (32), state root (32),
  header UTC seconds (8).
* Three nodes (94 each) in setup order contain owner (20), epoch (8),
  signing key (32), encryption key (32), status (1), roles (1).
* Four edges (99 each) and two connections (97 each), each group in
  setup order, start with source and destination node IDs (32 each),
  version, source epoch and destination epoch (8 each). Source and
  destination must be different selected nodes.
* Edge suffix is cost (4), maximum ciphertext (2), traffic mask (4),
  status (1). Connection suffix is traffic mask (4), maximum hops (1),
  maximum ciphertext (2), status (1), allowed edges (1). Bit i from
  least significant means e_i. Bits 4 through 7 must be zero.

## Read and use

1. A terminal error persists until S or T. Between reads tick never decreases,
   and wall minus tick must stay within 5 seconds of its initial and
   previous values. Otherwise terminal TIME_UNTRUSTED. Retain the
   greatest offset seen, including at a pending marker.
2. On a new verified record the probe tick must be nondecreasing and
   no greater than tick. Absolute difference between issued and UTC is
   at most six seconds. Otherwise terminal TIME_UNTRUSTED. A probe older
   than six seconds at admission causes terminal STATE_UNAVAILABLE.
3. Check header time on admission and at use. More than five seconds
   ahead of UTC gives TIME_UNTRUSTED. Age above 1800 seconds using
   either UTC or floor((tick + greatest offset)/1 second) gives
   STATE_STALE. An admission failure is terminal. Require all node
   and rule statuses in 0,1,2. For status 1 nodes require roles in
   1,2,3, positive epoch and nonzero owner and keys. Structural or
   status failure gives terminal STATE_UNAVAILABLE. Accept an identical
   snapshot or a higher height with later timestamp and different block
   hash. Otherwise terminal STATE_CONFLICT. Advance sequence and probe
   tick only on success. Keep the eight most recent distinct snapshots
   in insertion order. Identical repetitions do not refresh header time.
4. Without a latest snapshot return STATE_UNAVAILABLE. Check latest
   age even when marker is pending. A pending marker or latest probe
   older than six seconds at use gives STATE_UNAVAILABLE. Look up C
   by all 80 bytes, with FINALITY_REQUIRED for a miss. Check C age.
   Use failures do not erase or renew the snapshot. No simultaneous
   errors or requests after terminal error are included in this exercise
   except a repeat checking a latched failure while the tip is fresh.
5. On ACCEPT check each path separately against C and latest. Every node
   on that path must have identical bytes in both and status 1, otherwise
   KEY_REVOKED. R needs role bit 1 (mask 2). Find the unique directed
   connection between the two endpoints and the two directed edges
   between successive path nodes by their endpoints in C. Require each
   matching rule to be identical in latest at the same selection index,
   active (status 1), version 1 and bound to the corresponding node epochs.
   All three rules must allow traffic bit 0 (mask 1) and 208 ciphertext
   bytes. Connection must allow at least two hops and both edge bits.
   Missing or ambiguous rules or any failed role or rule check gives
   POLICY_DENIED. Otherwise add the two edge costs in a wide integer.

The scenarios use ordinary, single-cause failures. There is no precedence
claim for combinations beyond the ordering above. A path check is a state
query with explicit traffic and size, not evidence of a delivered packet.
