# BOOTSTRAP-016 · Verify one relay key change

Experimental offline interface for a single transition from installed
H3 to candidate H4. The caller supplies the trusted local IXP3 profile,
relay slot, separately authorized **new** pin and the exact installed
H3 frame. H3 must already have passed history, name and policy checks.
Only the last 939 octets come from the candidate. Never obtain a local
pin or the installed frame from that candidate.

## Invocation

Run once with no arguments. Read exactly 2223 binary octets on standard
input followed by EOF. Reject on the 2224th octet. Use no separators,
padding or Ethernet FCS. Offsets are decimal, zero based, in octets.
Slices exclude the end. Integers are unsigned and big-endian. Quoted
tags are ASCII. `||` concatenates raw bytes and `00` denotes a zero
octet in hash inputs. `H` is SHA-256 with raw 32-octet output.

- Success writes one octet `02` (the relay's new key epoch) followed by
  the 32-octet H4 identity to standard output, leaves standard error
  empty and exits 0.
- Invalid input, a read error or any argument leaves standard output
  empty, writes ASCII `REJECT` and one LF to standard error and exits 1.

## Input

| Input slice | Content |
| --- | --- |
| [0:4] | `IXP3` |
| [4:36] | Nonzero network identifier |
| [36:56] | Nonzero registry namespace |
| [56:184] | Four 32-octet Ed25519 witness public keys, slots 1 through 4 |
| [184:312] | Four 32-octet H3 device pins, slots 1 through 4 |
| [312:313] | Local relay slot `r`, 3 or 4 |
| [313:345] | Nonzero authorized H4 pin for slot `r` |
| [345:1284] | Installed IXU2 frame H3 |
| [1284:2223] | Candidate IXU2 frame H4 |

A nonzero value has at least one nonzero octet. All eight 32-octet
values in `input[56:312]` must be nonzero and pairwise distinct.
The profile for both frames is
`H("IPvX/BOOTSTRAP-003/profile" || 00 || input[4:184])`.

## Frame checks

For each 939-octet frame `F`, start offsets at its Ethernet destination.

| Frame slice | Required value |
| --- | --- |
| [0:14] | Hex `02 01 00 00 00 rr 02 01 00 00 00 05 88 b5`, with `rr` equal to `r` |
| [14:18] | `IXU2` |
| [18:19] | `r` |
| [19:20] | Selector `r − 2` |
| [20:22] | Certificate length 361, hex `01 69` |
| [22:26] | `IXB1` |
| [26:58] | Derived profile |
| [58:66] | Height 3 for H3, 4 for H4 |
| [66:74] | Issue time in Unix seconds, 2000000004 for H3, 2000000005 for H4 |
| [74:106] | Nonzero predecessor identity, equal to H3 identity in H4 |
| [106:138] | Nonzero registry commitment for this frame |
| [138:158] | Exact `input[36:56]` |
| [158:190] | Nonzero name root, identical in both frames |
| [190:191] | Witness mask in hex, `0d` for H3, `0b` for H4 |
| [191:383] | Three consecutive 64-octet signatures |
| [383:639] | Four device pairs, slots 1 through 4 |
| [639:789] | H3 proof for `one.lab`, copied exactly into H4 |
| [789:939] | H3 proof for `two.lab`, copied exactly into H4 |

For each frame form `M = "IPvX/BOOTSTRAP-001" || 00 || F[22:190]`.
Verify all three signatures over `M` with plain Ed25519, without prehash
or context, in witness slot order 1, 3, 4 for H3 and 1, 2, 4 for H4.
The checkpoint identity is `H(M)`. The mask and signatures are outside
`M`. Check the envelope and supporting bytes separately.

Each device pair is a 32-octet Ed25519 public key followed by a
32-octet X25519 public key. Its pin is `H(Ed25519 || X25519)`. Match
all four H3 pairs to the local H3 pins. All eight H3 public keys and
the four witness keys must be nonzero and pairwise distinct. H4 must
preserve the three pairs outside slot `r` byte for byte. Both new keys
in slot `r` must be nonzero, distinct from each other and different
from each of the twelve earlier public keys. Match the new pair's pin
to `input[313:345]`.

## Registry commitments

Hash the single ASCII line for the corresponding height with `H`,
without whitespace or a trailing newline. Preserve the sorted object
keys and array order. Replace every `Ei` and `Xi` inside quotes by
the 64 lowercase hex characters of slot i's Ed25519 and X25519 public
keys from **that frame**. Substitute the numeric arrays below for
`W` and `A` without quotes.

| Relay | Selector | W at both heights | A at H4 | Pair replaced at H4 |
| --- | --- | --- | --- | --- |
| 3 | 1 | `[1,2]` | `[1,1,2,1]` | `E3`, `X3` |
| 4 | 2 | `[2,1]` | `[1,1,1,2]` | `E4`, `X4` |

H3 uses the STACK-001 registry.

```text
{"allowed":[[1,3,2],[1,4,2],[2,3,1],[2,4,1]],"links":[[1,3,1],[3,2,1],[2,4,2],[4,1,2]],"registrations":[["E1","X1"],["E2","X2"],["E3","X3"],["E4","X4"]],"schema":"STACK-001","withdrawn":W}
```

H4 adds the key epochs and keeps the same withdrawal direction.

```text
{"allowed":[[1,3,2],[1,4,2],[2,3,1],[2,4,1]],"epochs":A,"links":[[1,3,1],[3,2,1],[2,4,2],[4,1,2]],"registrations":[["E1","X1"],["E2","X2"],["E3","X3"],["E4","X4"]],"schema":"BOOTSTRAP-016","withdrawn":W}
```

## Scope of success

The result identifies a matching signed successor relative to the
supplied local state. The checker has no clock, storage or network.
It does not establish H3 ancestry, recompute name proofs, prove
possession of device private keys, detect competing histories or
establish freshness. The caller remains responsible for these checks,
durable installation and packet policy. Success grants no forwarding
permission.
