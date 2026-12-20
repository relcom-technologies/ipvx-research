# IXT3 · Assess one signed time round

This experimental offline interface lets a device estimate a closed
interval of possible times from three or four signed observations. It
returns the checkpoint the suppliers reported and the interval at the
requested evaluation time. It confers no permission to forward data.
It neither verifies registry history nor reads or sets a system clock.

## Invocation

Run once with no arguments after the program name. Read one binary
frame from standard input through EOF. Its exact length is 514 octets
for three replies or 616 for four. A reader can stop and reject upon
reading a 617th octet. No outer length, padding, newline or second
frame is allowed. No network, private key or persistent state is needed.

Validate the entire operation before emitting a result. On success
write exactly the 37 binary octets defined below to standard output,
leave standard error empty and exit 0. On any argument, input read,
length, format, verification or calculation failure, leave standard
output empty, write the ASCII word `REJECT` followed by a single LF
(0x0a) to standard error and exit 1. Do not return a partial result
or try again with fewer replies.

## Input

Offsets start at zero. Lengths count octets. Slices `[a:b]` include
offset `a` and exclude `b`. Integers are unsigned and big-endian.
All time fields use integer milliseconds. Time coordinates are offsets
from the laboratory epoch of 2000000000 UTC Unix seconds. Durations
are elapsed times. Bounds are inclusive. A nonzero byte string
contains at least one nonzero octet.

| Offset | Length | Field | Required value |
| ---: | ---: | --- | --- |
| 0 | 4 | Frame tag | ASCII `IXT3` |
| 4 | 128 | Local pins | Four 32-octet Ed25519 public keys in supplier slot order 1 through 4 |
| 132 | 4 | Request tag | ASCII `IQT3` |
| 136 | 32 | Network profile | Nonzero |
| 168 | 1 | Requesting relay | 3 or 4 |
| 169 | 32 | Challenge nonce | Nonzero |
| 201 | 2 | `rtt` | Duration from sending the request to closing the collection round, 0 to 250 |
| 203 | 2 | `age` | Duration from round close to evaluation, 0 to 5000 |
| 205 | 2 | `floor` | Previously trusted lower time bound, 0 to 30000 |
| 207 | 1 | `n` | 3 or 4 |
| 208 | 102 × n | Replies | Exactly n complete records |

Check all four pins for nonzero, pairwise distinct values, including
any unused pin. Require exactly `208 + 102*n` octets. The outstanding
request `Q` is the exact 69 octets `input[132:201]`.

## Replies and authentication

For each index `i` from zero through `n-1`, let `p = 208 + 102*i`.
The table gives offsets relative to `p`. The order of replies is free.

| Offset | Length | Field | Required value |
| ---: | ---: | --- | --- |
| 0 | 1 | Supplier slot `s` | 1 through 4, used at most once |
| 1 | 1 | Reported checkpoint height | 1 through 8 |
| 2 | 32 | Reported checkpoint identity | Nonzero |
| 34 | 2 | `low_i` | Lower bound at observation |
| 36 | 2 | `high_i` | Upper bound at observation |
| 38 | 64 | Signature | Ed25519 over the message defined below |

Every record must satisfy `0 <= low_i <= high_i <= 30000` and
`high_i - low_i <= 100`. The 33 octets containing height and identity
must agree byte for byte across **all** records. Treat the identity
as opaque. No checkpoint body is supplied.

Use ordinary Ed25519 verification without an external prehash or
context. Select the 32-octet pin beginning at `4 + 32*(s-1)`.
Concatenate these three parts in order to form the 131-octet message.

1. The ASCII string `IPvX/BOOTSTRAP-013/time` followed by exactly one
   zero octet.
2. The complete request `Q`, including its tag.
3. The 38 octets `input[p:p+38]`, including the supplier slot.

Verify `input[p+38:p+102]` against that message. Reject the entire
frame if any signature fails, even for an observation that would have
no effect on the time estimate. The pins, frame tag, `rtt`, `age`,
`floor`, reply count and other replies are outside the signed message.

## Interval calculation

Use exact integer arithmetic with room for intermediate values up to
35250. Add the entire common round trip to each upper bound to cover
the delay from observation to round close. Leave lower bounds unchanged.
Do not truncate an intermediate bound to 30000.

For each possible omitted reply `j`, intersect the other `n-1` intervals.

```text
L_j = max(low_i)         over all i != j
U_j = min(high_i + rtt)  over all i != j
```

Keep every pair with `L_j <= U_j`, including a single common instant.
Reject if none remains. Take the smallest closed interval containing
all retained intersections, even if they are disjoint. Advance both
ends by the elapsed age exactly once.

```text
lower = min(L_j over retained pairs) + age
upper = max(U_j over retained pairs) + age
```

Require `floor <= lower <= upper <= 30000`. Reject any interval outside
these bounds, including partial overlap. Never clip it to fit. The
100 ms width check applies only to each original signed observation.

## Success output

| Offset | Length | Value |
| ---: | ---: | --- |
| 0 | 1 | Agreed height |
| 1 | 32 | Agreed identity, unchanged |
| 33 | 2 | `lower`, unsigned big-endian |
| 35 | 2 | `upper`, unsigned big-endian |

## Trust and limits

The local caller supplies the commissioned pins, the actual outstanding
request and trusted timing inputs. Commissioning assumes ordinary
Ed25519 public keys from correctly generated key pairs, held by
separate suppliers with keys dedicated to this role. The byte checks
cannot establish key provenance or independence. An untrusted party
able to choose the pins could supply its own observations.

The estimate assumes that at most one responding supplier reports an
incorrect time interval. Every correct interval contains the actual
time of an observation made between request and round close. The
caller bounds that delay by `rtt` and measures `age` on a monotonic
clock with zero rate error in this model. Omitting the faulty source
then leaves an intersection containing the true time at round close.
The same property holds if all respondents are correct. A successful
signature alone cannot establish civil time or checkpoint finality.

The caller must generate a fresh unpredictable challenge for each
round, consume it even on refusal, and bind the profile and relay to
local configuration. Each invocation sees only one frame. It cannot
detect reuse across invocations, a substituted local clock floor or a
regression from an earlier reported checkpoint. Preserving that state,
reacquiring time after restart, verifying registry updates, matching
the installed checkpoint and enforcing policy remain caller duties.
