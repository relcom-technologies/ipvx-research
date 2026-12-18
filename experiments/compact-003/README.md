# COMPACT-003 · Signed readiness for a compact link

Proposed optional extension for an already admitted BCP session. It
allows initial full-format operation without knowing the peer's codec.
This is an offline experiment. The optional record travels on an
in-memory control queue. There is no assignment of an EtherType,
protocol version or BCP message type. Do not send it to a BCP parser.
A future transport must demonstrate isolation from unmodified peers.

## Implementer procedure

Use the [BCP frame layout](../../docs/proposals/bcp-0.2/wire-format.json),
[context ID](../compact-001/README.md) and [full retransmission
rule](../compact-002/README.md). Work per directed port and current
authenticated session. Only DATA and RECEIPT are candidates. A BCP-only
port uses full frames and emits no readiness records. It ignores the
separate control queue. No message negotiates authentication, admission,
encryption, packet size, link sequence, policy or application semantics.

1. Begin in full format. The sender remembers the first full Ethernet
   frame sent for a context as its seed. Continue to send full frames
   immediately. Do not wait, replace the seed or reset its timer.
2. On the first successfully admitted full frame for that context,
   a supporting receiver installs it and sends one READY to the
   immediate sender on the same link. Sign using the receiver's current
   BCP link signing key. Never sign for a failed admission. No compact
   input, subsequent full frame or control record generates a READY.
3. Match a READY only against a pending outgoing seed on that port.
   Check its exact length and prefix, then verify the signature with
   the authenticated neighbour key pinned to the current session.
   Require sender monotonic age in [0,1000) ms since sending that seed.
   Allow at most three signature checks per seed. The first valid
   response enables compact output for that context. Ignore all others.
   A wrong, missing or late response leaves the full path available.
   If different frames were first on each side, continue in full.
4. Force a full DATA retry. Forward any full input in full and answer
   full DATA with a full receipt, even when the next port has received
   a valid READY. A later fresh source request may again be compact.
   A compact receiver expands using retained context and runs complete
   BCP checks with the received link header. Reject unknown, expired or
   invalid records without trying a different decoder. Never infer
   application success from READY. The ordinary receipt is still required.
5. Keep at most 64 entries per direction per port. Excess contexts stay
   full. No slot reuse within the session. Stop compact use at 300,000 ms
   from the local first seed or earlier session expiry. Monotonic time
   must be trustworthy. Discard both tables on replacement, restart,
   link loss or changed trust binding. Require a fresh BCP session after
   loss of negotiation state. Recheck all current rights on every frame.
   Stale sessions and withdrawn permissions cannot fall back to full
   traffic to bypass refusal.

### READY layout

Exactly 132 bytes. Byte ranges are zero-based and half-open.

| Bytes | Content |
| --- | --- |
| 0–4 | ASCII `IXA1` |
| 4–36 | COMPACT-001 context ID of the admitted seed |
| 36–68 | SHA-256 of its full Ethernet frame from destination MAC through the final signature, excluding FCS and capture metadata |
| 68–132 | Ed25519 signature over ASCII `IPvX/COMPACT-003/ready`, one zero byte and bytes [0,68) |

The context binds profile, kind, session, hop and path. The seed digest
also binds both link addresses, sequence and actual packet. READY is
separate from the BCP link sequence space. Processing it cannot advance
a replay floor, extend a session or change an outstanding request.
A neighbour can decline compression or falsely claim readiness. Loss
or injected invalid responses can prevent compression. The signature
does not guarantee that the neighbour retained any state.

[Seven public examples](examples.json) include DATA and RECEIPT in both
hop positions and a 1500-byte BCP payload. Decode lowercase hex for
`seed`, `peer` (receiver public key) and `ready`. These examples use
public BCP fixture keys. Their SHA-256 is
`d025db8789ac5445ded3a4b409f61f425473d97ee700514eba1e1ba1fb576b50`.

## Repeat the offline matrix

Use Python 3.13 with [the pinned packages](../../bcp/requirements.lock)
and Go 1.26. The Go test uses fresh local sessions with synthetic
membership. The four actors run in one address space. A, B and one
relay participate in each transfer. No wallets or external connections
are needed.

```sh
set -e
python3 -B -m unittest discover -s experiments/compact-003 -v
out=$(mktemp -d)
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local IPVX_READY_TRACE="$out/ready.jsonl" go test -tags stacklab -count=1 -run '^TestEthernetReady' -v ./...)
python3 -I -B experiments/compact-003/replay_ready.py "$out/ready.jsonl"
```

Run both source directions, each of two relay choices, all eight
support masks and all sixteen masks for dropping READY. Each case
uses four requests of 128, 128, 128 and 1 application bytes, with a
receipt before the next request. Require identical delivered bytes and
an empty sender outbox. Only one request is outstanding. The scheduler
delivers undropped READY immediately. There are no data or receipt
losses in this matrix.

Each JSON line identifies source, relay (`via`), support (`mode`, bits
0–2 for source, relay and destination), and `loss` (bits 0–3 for each
directed hop in request then receipt order). `keys` lists public signing
keys in support order. `frames` contains 16 Ethernet frames in exchange
order. `ready` contains the first four decisions in direction order,
including lost records and empty strings for no response. All binary
fields use lowercase hex. Fresh randomness changes the trace hash.
Compare totals and decisions across runs.

The Python replay verifies packet, hop and READY signatures against the
provided keys, frame hashes, per-direction sequences, session pairing,
paths, request bindings, relay preservation and actual encoding choices.
It uses no decryption keys. Public replay alone cannot authenticate
membership, recover plaintext, prove storage or confirm the loss mask.

## Local results, 2026-12-18

At revision `c0be13f3abdd64359f3cd06f2cb74f5467a87863`, Go completed
512 of 512 in-memory exchanges. Each receiver checked the exact
385 bytes. All requests were acknowledged. Python replayed 8,192
frames and 1,024 signed READY records. Of 256 directions enabled by
valid signatures, only 92 actually used IXC1. A full input forces
full output on all remaining hops for that request and response.
Loss masks that target an absent READY are redundant. Counts describe
this finite matrix, with no assumed frequency in a deployed network.

| Directions using IXC1 per case | Cases | IXC1 frames |
| --- | ---: | ---: |
| 0 | 448 | 0 |
| 1 | 48 | 144 |
| 2 | 8 | 48 |
| 3 | 4 | 36 |
| 4 | 4 | 48 |

Reconstructed full frames cost 9,102,336 bytes, including Ethernet
headers and both receipt hops. The encoded frames cost 8,936,736
bytes. The READY bodies cost another 135,168 bytes before any
framing. This leaves 30,432 bytes (0.33%) in this short matrix.
A separate control transport could erase the saving. Even when
comparing equal frame counts, the result depends on transfer size,
support and loss. This does not measure throughput or Ethernet cost.

The complete trace is separate. Its SHA-256 is
`d229d76f31208d293120cd314b191363615ce317fb0d6097523334f612aca052`.
[Case 113](sample.json) has all three nodes enabled and no lost
READY. Its 16 frames cost 10,578 bytes plus 528 bytes of READY, versus
17,778 bytes in full form. Mutating the recorded loss or support masks,
replaying a packet and altering the first or last byte of every key,
frame and response all caused rejection. The Go reader also rejected
924 single-byte mutations across the seven example records.

Both programs share authorship. Local tests of expiry, withdrawal and
reordering are separate from the 512 exchanges. The live COMPACT-002
observations used preconfigured support. Transport isolation, real
scheduling, simultaneous losses and unmodified external devices remain
open for COMPACT-003.
