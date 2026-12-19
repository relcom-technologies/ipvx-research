# Four devices and four witnesses · offline exercise 1

Use only disposable test keys on trusted local storage. All files exchanged
between participants are public. Keep each private directory at its own
participant. The lab coordinator needs no private files. This is a fixed
two-height exercise with synthetic time and a withdrawal selected in
advance, for evaluating other implementations. Do not use it to authorize
a live network. No production trust root or personal identity is provided.

## Local choices

Agree offline on an opaque 32-byte network number, a 20-byte naming registry
and a source, 1 or 2, whose permission to send to 3 minus that number will
be withdrawn. Select the [four devices](../bootstrap-002/README.md)
and four witness slots. Slots are 1 to 4 in each roster. A witness has
no forwarding rights. The witness quorum is three of four **keys**.
Do not infer three independent organizations from three signatures.

Before approving anything, obtain each public record directly from its
owner over an authenticated channel selected by the operator. Check the
order, identities and the intended roles. Confirm the network number,
naming registry, source and digest of the local pins with the other
participants independently of the assembler. The source is a local
choice stored at creation, not part of IXP3. Use a fresh directory for a
different exercise. A digest received with unknown pins is insufficient
to authenticate them.

## Commands and public file layout

The program reads one bounded binary input from stdin to EOF, writes
only its binary result to stdout and exits 0 on success. Use a new
destination for each result. Discard output on any failure. A rejected
input gives a nonzero exit with no result. Numbers on the command line
are single decimal digits. Hexadecimal arguments are exact lowercase
without prefix or separators. Braces below indicate file contents,
`||` means concatenation and `H` denotes SHA-256.

1. At each device run `init device SLOT SOURCE NEW_PRIVATE_DIR` with
   empty input. Retain the directory locally. Publish a 64-byte pair
   consisting of the Ed25519 signing public key followed by the X25519
   encryption public key (32 bytes each). At each witness use `init witness SLOT SOURCE
   NEW_PRIVATE_DIR` and publish its 32-byte Ed25519 public key. Use fresh,
   independently generated keys. No private storage format is a wire
   requirement. The local example expects private Unix directories,
   ordinary files, exclusive creation and directory synchronization.
2. Concatenate the four witness records, then the four device records,
   each group in increasing slot order, to form `roster.bin` (384 bytes).
   All twelve public keys must be distinct and nonzero. On each participant
   run `roster NETWORK_HEX REGISTRY_HEX` on this roster. The result is
   [IXP3](../bootstrap-003/README.md#local-input), exactly 312 bytes,
   saved as `local.bin`. It includes the four public witness keys and
   the four digests of the device pairs. Verify each local copy.
3. At each participant run `bind PRIVATE_DIR APPROVED_LOCAL_SHA256` on
   its own `local.bin`. Require an exact match to the independently
   chosen digest and the participant's slot. Binding has empty output
   and cannot be overwritten. The private directory must be owned by
   the calling user with mode 0700. Its single mode-0600 file changes
   from `seed.bin` to `bound.bin` after the binding is written and
   synchronized. An interrupted store containing both files must be
   discarded. These files depend on the integrity of
   local storage. Copying, replacing or rolling back private directories
   is outside the exercise.
4. The coordinator runs `questions` on `local.bin`. Split its 332 bytes
   into four 83-byte Ethernet IXQ2 challenges in slot order. Send each
   one only to the intended device. The device runs `enroll PRIVATE_DIR`
   on its own challenge. Collect the 211-byte Ethernet IXE2 replies.
   Concatenate each question then its reply, in increasing slot order,
   into `enroll.bin` (1,176 bytes). Check the four fresh nonzero
   nonces for distinctness. Check both Ethernet addresses and type,
   profile, slot, echoed challenge, public pair, pin and signature.
5. Every participating witness runs `attest PRIVATE_DIR` on
   `enroll.bin`. Verify enrollment from locally approved pins before
   deriving **both** statements as below. The reply consists of the
   witness slot (one byte), the first 64-byte Ed25519 signature, then
   the second. Both statements are authorized together by this local
   action. There is no generic sign-bytes operation. The same approved
   registrations, profile and source derive the same pair on retry.
6. Concatenate three or four complete votes in any order as `votes.bin`.
   Run `assemble SOURCE` on `{local.bin} || {enroll.bin} || {votes.bin}`.
   Require every supplied signature at both heights and reject duplicate
   slots or trailing bytes. Save the result as `boot.pcap`. The two
   body digests do not depend on signature order or the selected quorum.
   The public directory has just these five binaries and `source.txt`
   containing the one source digit and an LF.
7. For public review, run `check SOURCE APPROVED_LOCAL_SHA256` on
   `{local.bin} || {boot.pcap}`. Success returns one JSON object with
   lowercase hex `profile`, `initial` and `final` digests and LF.
   This checks the exact constructed transcript. Also replay it with
   the pre-existing readers at test second 2000000004. A reviewer
   still needs their own trusted local inputs and must verify authorship
   separately.

## Checkpoint construction

Use the [BOOTSTRAP-003](../bootstrap-003/README.md) profile and
predecessor derivation. Follow [INTEROP-002](../interop-002/README.md)
for the fixed registrations, names, proof encoding, permissions, MAC
addresses and signed domains. Keep the two 150-byte name proofs in
`one.lab`, `two.lab` order. Only profile, namespace, keys, nonces
and the quorum vary. Neither the names nor their owners change at
withdrawal. The device registrations, ownership convention, epoch,
peer IDs, two possible routes in each direction and assignments are lab
constants. No ownership transaction is implied.

Construct the [168-byte IXB1 body](../bootstrap-001/README.md#binary-test-object)
for height 1 at 2000000000 with neither direction withdrawn. Height 2
at 2000000004 commits to withdrawal of SOURCE to 3 minus SOURCE.
Its predecessor is H(domain || first body). Each witness signature
covers the exact ASCII domain `IPvX/BOOTSTRAP-001` followed by one
zero octet and the corresponding body. Encode the bitmap with bit
slot−1 per signer and append signatures in increasing slot order.
The mask must be the same at both heights in this exercise.

Use classic little-endian Ethernet PCAP 2.4, microseconds, snap length
65535, other global fields zero. No FCS. Include the eight enrollment
frames, four IXU2 updates at height 1 in slot order, then three IXU2
updates at height 2 in order 4, 3 minus SOURCE, SOURCE. Use second
2000000000 for records 0–11 and 2000000004 for records 12–14. The
microsecond field is the zero-based record index. Both lengths equal
the exact frame length. No missing or extra records.

The IXB1 checkpoint commits to registered keys and registry state,
not the challenge nonces. Reassembling the same state after another
valid enrollment can reuse the same signatures. These transcripts
do not establish when a signer observed an enrollment, proof of
possession of an encryption secret or finality in a live registry.
