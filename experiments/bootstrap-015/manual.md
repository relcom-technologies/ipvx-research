# IXQ5 · Verify a relay's request for a complete update

Experimental BOOTSTRAP-015 interface at the update source. A relay that
knows checkpoint H3 but lacks its supporting data can request the complete
IXU2 frame. This stateless verifier authenticates one request and returns
its attempt number. The source decides whether to reply.

## Invocation

Run once with no arguments after the program name. Read binary standard
input through EOF. Require exactly 180 octets. Reject immediately on
reading a 181st octet. Use no clock, storage or network.

- On success write the **single raw attempt octet** to standard output,
  leave standard error empty and exit 0. Append no newline.
- On any error, including an argument, read failure or invalid input,
  leave standard output empty, write ASCII `REJECT` followed by one LF
  (hex `0a`) to standard error and exit 1.

## Input layout

Offsets are absolute and zero based. Slices exclude the end. A nonzero
field contains at least one nonzero octet. The trusted caller supplies
the first 65 octets from local records bound to this control channel.
Only the remaining 115 octets travel on the link. There is no padding,
separator or Ethernet checksum.

| Offset | Size | Required content |
| ---: | ---: | --- |
| 0 | 1 | Expected relay slot `r`, hex `03` or `04` |
| 1 | 32 | Nonzero, previously verified Ed25519 public key for relay `r` |
| 33 | 32 | Nonzero, previously verified H3 checkpoint identity |
| 65 | 14 | Ethernet header in hex `02 01 00 00 00 05 02 01 00 00 00 rr 88 b5`, where `rr` equals `r` |
| 79 | 4 | ASCII `IXQ5` |
| 83 | 1 | Attempt number, hex `01`, `02` or `03` |
| 84 | 32 | Exact copy of `input[33:65]` |
| 116 | 64 | Relay's Ed25519 signature |

## Verification

Check every field above. Concatenate ASCII `IPvX/BOOTSTRAP-015/request`,
one zero octet and `input[65:116]` in that order. This 78-octet message
includes the entire Ethernet header and the first 37 payload octets.
Verify `input[116:180]` over that message with `input[1:33]` using plain
Ed25519 without prehash or external context. Return `input[83]` only
after all checks pass.

## Source and relay responsibilities

On each isolated control channel the source tracks the highest accepted
attempt for the bound relay and H3 identity, initially zero. Accept only
a verified attempt strictly above that number. Gaps are allowed. Record
the new number before sending a reply. This exercise makes no claim of
replay protection across source restarts.

If local policy permits a reply, use the source's own verified IXU2 for
this relay and checkpoint on the same channel. A request grants no
forwarding rights. The relay must keep forwarding closed while the
update is missing and verify the full reply through its ordinary IXU2
installation procedure before applying the resulting policy.
