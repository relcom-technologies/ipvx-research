# IXD4 · Reconstruct a withdrawal from cached evidence

This BOOTSTRAP-014 proposal covers one transition from installed H2 to
H3 with unchanged device keys and name proofs. [IXN4](manual.md) only
announces a checkpoint. IXD4 also lets a relay try to reconstruct a
complete IXU2 update. Neither frame alone grants permission to forward.

## Wire bytes

Offsets start at the Ethernet destination. Slice ends are exclusive.
All integers are unsigned big-endian. Tags are ASCII. Concatenation is
`||`. There is no padding, FCS or local provisioning prefix. For relay
`r` (3 or 4), `L` is the 14-octet header in hex
`02 01 00 00 00 rr 02 01 00 00 00 05 88 b5`, with `rr` equal to `r`.

| Full IXU2 slice | Content |
| --- | --- |
| [0:14] | `L` |
| [14:18] | `IXU2` |
| [18:19] | Relay slot `r` |
| [19:20] | Selector, 0 at H2 and 1 or 2 at H3 |
| [20:22] | Certificate length 361, hex `01 69` |
| [22:190] | Signed IXB1 body, 168 octets |
| [190:191] | Witness mask, hex `0e` at H2 and `0d` at H3 |
| [191:383] | Three 64-octet Ed25519 signatures in ascending selected slot order |
| [383:639] | Slots 1 through 4, each a 32-octet Ed25519 public key then a 32-octet X25519 public key |
| [639:789] | Proof for `one.lab` |
| [789:939] | Proof for `two.lab` |

For the issuer's 939-octet H3 frame `U`, transmit exactly 412 octets.
The selector and hint are unsigned. The certificate is unchanged.

```text
hint(S) = SHA-256("IPvX/BOOTSTRAP-014/support" || 0x00 || S)
D = L || "IXD4" || U[19:20] || hint(U[383:939]) || U[22:383]
```

## Receiver order

1. Serialize processing with packet decisions. Check length, link and
   tag. Authenticate `L || "IXN4" || D[51:412]` using the local IXP3
   pins and the [IXN4 signature rules](manual.md). Require H3, timestamp
   2000000004 and mask `0d`. With trusted time require the issue second
   to be in `[now − 1800, now + 5]`. Reject failure of any of these
   checks before advancing the target.
2. **Before checking the selector, hint or cache**, durably remember
   the signed identity and raise the target to the greatest verified
   height. Never lower it. A different authenticated identity at a
   remembered height records a persistent conflict. Keep forwarding
   closed across a gap, conflict or mismatch with the installed view,
   including after reopening the store. A higher target supersedes H3.
3. Require the target to be this H3 and the current contiguous record
   and installed packet view to agree on fresh H2, timestamp 2000000003,
   identity and state commitment. H3 must name this H2 as predecessor.
   Check the cached full frame `C` against the H2 layout above. Verify
   its certificate again and require the same authenticated H2.
4. Require `D[18]` to be 1 or 2 and `D[19:51] == hint(C[383:939])`.
   Check all eight device keys and four witness keys are nonzero and
   distinct. Match each device pair's SHA-256 to its pin. Recompute the
   [two proofs and name root](../bootstrap-009/assembly.md#name-root-and-proofs)
   and match both proofs bytewise and both signed roots. Rebuild the
   [registry commitments](../bootstrap-009/assembly.md#fixed-device-registry)
   using `W = null` for H2. For H3 set `W` to `[1,2]` if `s = D[18]`
   is 1 and to `[2,1]` if it is 2. Compare both signed commitments.
   Verify both name bindings and the two directions of policy on both
   relay paths. Only the direction from `s` to `3-s` is withdrawn.
5. Reconstruct the 939 octets below. Run the ordinary IXU2 verifier
   again, including sequence, signatures, state and proofs. Require
   installation of this exact H3 identity. Require grant age in
   `[0, 4500)` ms and normal BCP checks at admission and transmission.

```text
L || "IXU2" || C[18:19] || D[18:19] || 0x01 || 0x69 || D[51:412] || C[383:939]
```

Missing or unsuitable cached bytes, mismatched hints or unusable support
leave the H3 target in place. Wait for a complete update. Never fall
back to H2. Signature errors, conflicts and storage faults are errors
outside cache recovery. The [comparison procedure](delta-plan.md)
checks every reconstructed octet against the issuer's full H3. It
defines no retransmission protocol or conflict resolution procedure.
