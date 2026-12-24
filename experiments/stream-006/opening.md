# STREAM-006 · An opening for arbitrary files

**Experimental proposal.** IXO3 supplies the size and actual SHA-256
of a file through authenticated BCP messages on two routes. The two
endpoints agree on the same object before using its bulk record keys.
An ordinary delivery receipt alone does not confirm that the receiving
application understood an opening.

This profile requires explicit agreement by both peers. Keep the
[IXO2 patterned-file format](../stream-002/README.md) separate. Never
interpret one format as the other or silently fall back. Keep the BCP
0.2 envelope and the IXB2 bulk layout unchanged. The four-byte marker
is local to this experiment. No standard identifier is assigned.

## Wire proposal

All integer fields below are unsigned and big-endian. H means SHA-256
over the indicated bytes, with a raw 32-byte result. Quoted labels
are ASCII without quotation marks, and NUL is one zero byte.

Use the same authenticated BCP profile, checkpoint, endpoint identities
and key epochs for both requests. Verify the policy and version for
each direction. Select the permitted primary path first and an alternate
with no shared interior nodes. Reject loops and unauthorized hops. The
fixture has seven edges per path. Authorize the opening ciphertexts
and separately check permission for bulk ciphertexts up to 1,308 bytes
for DATA and 60 for ACK. This opening alone grants no forwarding rights.

Send one BCP DATA per lane in order, waiting for the matching receipt
before proceeding. The decrypted request is exactly 128 bytes.

| Offset | Bytes | Value |
| ---: | ---: | --- |
| 0 | 4 | ASCII `IXO3` |
| 4 | 16 | Fresh nonzero stream ID, identical on both lanes |
| 20 | 8 | Object size from 1 through 1,000,000,000 bytes |
| 28 | 32 | H of the exact file bytes, with no text conversion |
| 60 | 32 | Fresh lane DATA key |
| 92 | 32 | Fresh lane ACK key |
| 124 | 1 | Lane number, first 0 then 1 |
| 125 | 3 | All zero |

All four content keys must be nonzero and pairwise distinct. Require
identical bytes 4 through 59 on the two lanes. The digest field can
contain any 32 bytes. Verify it against the completed file before
issuing the final bulk ACK.

For each exact request plaintext P derive the following values.

- `message = H("IPvX/IXO3/open" || NUL || P)`
- `request_hash = H(P)`
- `C[i] = H(immutable BCP DATA bytes for lane i)`

Use the immutable portion defined by [BCP 0.2](../../docs/proposals/bcp-0.2/README.md)
including the origin signature and excluding the mutable hop envelope.
Check the packet's immutable hash at every hop. The two contexts must
be nonzero and distinct. Only endpoints may see the plaintext. Do not
log opening keys. The lab uses in-memory BCP journals because the sender's
request journal includes the entire plaintext.

## Receiver and sender decisions

1. Require an authenticated, newly delivered lane 0 request for this
   exchange. Check the layout and request identities. Stage it only.
   Return a BCP phase 1 receipt with an empty result.
2. On the same object, check the lane 1 request and both key pairs
   before issuing a phase 2 receipt. Its result is exactly
   `H("IPvX/IXO3/ready" || NUL || C[0] || C[1])`. This completes the
   opening. It makes no statement about delivery of the file.
3. For each receipt require the exact reverse node path and link sessions,
   the corresponding request identity and the authenticated destination
   as responder. Require both receipts before committing the common
   metadata. A generic phase 1 receipt for lane 1 cannot complete the pair.
4. Stop on missing, reordered, duplicate or conflicting inputs. Discard
   staged material on failure. The lab starts a fresh session per case.
   Concurrent streams, retry of a lost opening, durable recovery and
   changes to a live registry are outside this profile.

The BCP receipt plaintext concatenates the original source (32 bytes),
message (32), request hash (32), phase (1), seven zero bytes, result
length (2), H(result) (32) and result. The resulting lengths are 138
and 170 bytes. The two requests each have 144 bytes of ciphertext.
The receipt ciphertexts have 154 and 186 bytes.

## Standalone byte check

The [public example](example.json) is a synthetic test with public
dummy keys and contexts. Concatenate the decoded hexadecimal fields
in order as `source || opens[0] || opens[1] || contexts[0] || contexts[1]
|| receipts[0] || receipts[1]`. This 660-byte input is a local test
interface. Its SHA-256 is
`18b746e1b15062a6b198b9d68141fbf8e684c23fbd61258be6fab393e1f68f3b`.
The original source must be positive. On success return the 56 bytes
of common metadata, matching `manifest`. On failure release no bytes.
For a command-line implementation read one such input and EOF, write
the binary result and exit zero on success or one on rejection.

The byte check assumes that a trusted caller has already verified the
BCP packets and supplied their actual immutable hashes. It cannot infer
who sent the bytes or verify the routes.
