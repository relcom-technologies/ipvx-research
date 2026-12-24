# IXN4 · Authenticate one checkpoint notice

Experimental BOOTSTRAP-014 offline interface. Read one candidate notice
against trusted local pins. Return the signed height and checkpoint
identity. A notice may give the relay reason to stop using an older
grant. It cannot grant access, install a checkpoint or resume forwarding.

## Invocation

Run once with no arguments after the program name. Read standard input
as binary through EOF. The only possible total lengths are 692 and 756
octets. Reject upon reading a 757th octet. No padding, separator, extra
frame or Ethernet checksum is present. Use no clock, storage or network.

- Success writes 33 binary octets to standard output, leaves standard
  error empty and exits 0. Write the height as one unsigned octet
  followed by the 32-octet identity defined below.
- Any invalid input, argument or read error leaves standard output empty,
  writes ASCII `REJECT` and one LF (hex `0a`) to standard error and exits 1.

## Input layout

Offsets are absolute, zero based, in octets. Slices exclude the end.
Integers are unsigned and big-endian. Text tags use ASCII. A nonzero
field has at least one nonzero octet.

| Offset | Size | Required content |
| ---: | ---: | --- |
| 0 | 4 | `IXP3` |
| 4 | 32 | Nonzero network identifier |
| 36 | 20 | Nonzero registry namespace |
| 56 | 128 | Four 32-octet Ed25519 witness public keys in slot order 1 through 4 |
| 184 | 128 | Four 32-octet device pins |
| 312 | 1 | Locally expected relay `r`, either 3 or 4 |
| 313 | 14 | Ethernet header in hex `02 01 00 00 00 rr 02 01 00 00 00 05 88 b5`, where `rr` equals `r` |
| 327 | 4 | `IXN4` |
| 331 | 4 | `IXB1` |
| 335 | 32 | Derived profile |
| 367 | 8 | Height from 2 through 8 |
| 375 | 8 | Issue time in Unix seconds from 2000000001 through 2000000021 |
| 383 | 32 | Nonzero predecessor identity |
| 415 | 32 | Nonzero state commitment |
| 447 | 20 | Exact local registry namespace from offset 36 |
| 467 | 32 | Nonzero name root |
| 499 | 1 | Witness mask, one of hex `07`, `0b`, `0d`, `0e`, `0f` |
| 500 | 192 or 256 | One 64-octet signature for every set bit |

The caller supplies the first 313 octets locally. Only the remaining
379 or 443 octets form the Ethernet frame. All eight 32-octet values
between offsets 56 and 312 must be nonzero and pairwise distinct.

## Computation

Use concatenation in the order shown. Each `NUL` is one zero octet.
All hashes are raw 32-octet SHA-256 results.

1. Compute the profile as SHA-256 of ASCII `IPvX/BOOTSTRAP-003/profile`,
   NUL and `input[4:184]`. Compare with `input[335:367]`.
2. Construct the signed message from ASCII `IPvX/BOOTSTRAP-001`, NUL
   and the complete 168-octet body `input[331:499]`.
3. Require total length `500 + 64 × popcount(mask)`. Bit 0 selects
   slot 1 and bit 3 selects slot 4. In increasing order of selected
   slots verify each corresponding signature over the same message
   using plain Ed25519, without prehash or external context. Every
   selected signature must pass, including the fourth if present.
4. The checkpoint identity is SHA-256 of that signed message. Emit
   the result only after all checks pass.

The relay address and mask are outside the signed body. Two authorized
witness sets can certify the same checkpoint identity. The receiver
assumes locally commissioned keys. A valid notice alone establishes
neither currency nor continuity. The caller must track conflicts and
the highest authenticated height durably. To use a grant it still needs
the matching complete IXU2 update, contiguous history, verified state
and proofs, a fresh time bound and the ordinary packet policy checks.
