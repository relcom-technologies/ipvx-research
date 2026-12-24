# INTEROP-003 · Reconstruct and verify a compact link record

Proposed, independently scored exercise for device and router authors.
The [input](cases.json) is derived from [COMPACT-002](../compact-002/README.md)
Ethernet captures. Each case stands alone. No test service, online
registry, private keys or original implementation are needed.

## Inputs

Use the original JSON bytes, including the final LF. SHA-256 is
`e2a1b0d1e7f9e510f37dd9907d121def9a96201137634cac571c3ddb3a0f70d9`. The top-level `profile` is the
32-byte BCP profile ID. `cases` contains 96 objects with integer IDs
1 through 96. Binary strings are lowercase hex. Assume an already
authorized point-to-point link and the supplied public keys. Time,
membership, registry state and payload decryption are outside this
exercise. The synthetic age tests the context lifetime alone.

| Field | Meaning |
|---|---|
| seed | A full, previously admitted Ethernet frame with BCP0 payload |
| wire | Candidate Ethernet frame with IXC1 payload |
| source_key | Ed25519 public key of the originating signer |
| hop_key | Ed25519 public key of the immediate sender |
| cached | Whether the context survived since seed admission |
| age_ms | Milliseconds since setup on a trusted monotonic clock |
| floor | Highest accepted link sequence, unsigned 64-bit integer |

## Decision

1. Read the [BCP frame layout](../../docs/proposals/bcp-0.2/wire-format.json).
   Use [COMPACT-001](../compact-001/README.md) to derive the seed context.
   Require a retained context with age in [0,300000) milliseconds and
   the same 14 Ethernet header bytes on both frames.
2. Require the exact IXC1 magic and matching context ID. Restore the full
   payload and prepend the actual Ethernet header. Reject malformed or
   noncanonical frames and any expanded payload above 1500 bytes.
3. Check both full frames against the profile, ciphertext hash, immutable
   body hash, source signature and link signature. Verify the source
   signature over the BCP `packet` input and the link signature over the
   `hop` input with their respective keys. The candidate sequence must
   exceed both the seed sequence and `floor`.
4. On success return `VERIFIED` and SHA-256 of the entire reconstructed
   Ethernet frame including the 14 link bytes, excluding PCAP metadata
   and FCS. On any failure return `REJECT` and an empty hash. Never infer
   application admission or permission to forward from this decision.

## Output and comparison

Return one JSON object with `request_sha256` for the unmodified input
and `answers` in order. Each answer has exactly `id`, `code` and
`frame_sha256`. Use lowercase hex for hashes. Keep the first response
and its hash before consulting any implementation or expected results.

From a reviewer checkout run the comparator with standard Python 3.13.

```sh
python3 -I -S -B experiments/interop-003/check_link.py link-answer.json
```

The Python and Go readers in this repository share authorship. Local
agreement and a third-party score are separate from implementation
independence, network admission and release approval.
