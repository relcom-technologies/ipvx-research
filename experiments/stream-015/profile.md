# Alternate renewal by two signed ROUTE waves

**Experimental local profile, round 1 only.** Implementations must opt
in at opening. An ordinary cached BCP ROUTE never extends an IXB2 grant.
This profile uses the [existing ROUTE encoding and signatures](../../docs/proposals/bcp-0.2/README.md)
and gives the 32-byte advertisement nonce an additional interpretation.
No new EtherType, issuer, signature primitive or registry write is needed.

## Pinned inputs

Provision a verified pair after both IXO3 receipts. Accept only the
second lane, a path of eight distinct nodes, seven current neighbour
sessions and one immutable checkpoint pair. Serialize the following
fields in order, big-endian without padding. Array entries follow
the indicated path order. Source is the first alternate node.

| Input | Bytes |
| --- | ---: |
| Profile ID | 32 |
| Packet checkpoint and latest accepted checkpoint | 80 each |
| Primary and alternate IXO3 context digests | 32 each |
| Source NFT | 32 |
| Length, original expiry, extended expiry in microseconds except length in bytes | 8 each |
| Lane 1, round 1, node count 8 | 1 each |
| Alternate NFT and key epoch, sender to receiver | 8 × (32 + 8) |
| DATA connection rule and version then seven edge rules and versions in DATA order | 8 × (32 + 8) |
| ACK connection rule and version then seven edge rules and versions in ACK order | 8 × (32 + 8) |
| Neighbour session IDs in DATA order | 7 × 32 |

The result is 1,499 bytes. The local fixture pins version 1 for every
rule, epoch 1, 43,520 bytes and deadlines of 4,000,000 and 6,700,000 µs.
A new opening uses new contexts and sessions. No state in an incoming
ROUTE may replace these pinned inputs.

## Correlation and authorization

Let `S` be SHA-256 of these bytes. Let `D` be ASCII
`IPvX/STREAM-015/route` followed by one zero byte. The origin of each
wave generates 16 fresh random bytes `R`. Phase `P` is one byte,
zero for the request, one for the answer. `Q` is 32 zero bytes in a
request and the full request nonce for the answer. Use

```text
nonce = R || SHA-256(D || S || P || Q || R)[0:16]
```

The suffix is a public correlation check. Authority comes from BCP
signature and session checks plus the pinned local policy. The origin
advertises just itself for two seconds. Each exporter keeps the nonce,
issue time and expiry unchanged and appends its own signature to the
signed chain by prepending its node and its edge to the previous peer.

The receiver of an outward announcement expects the exact reverse
suffix toward the sender. The return wave proves the exact forward
suffix toward the receiver. Verify the immediate peer and the original
session, sequence freshness, signed path, rule versions, epochs, both
checkpoints and the expected phase. Accept each phase once. Refuse all
replacement routes, including cheaper ones. At a local permission
decision check DATA at 144 and 1,308 bytes and ACK at 186 and 60 bytes,
together with the seven-hop limit. Sample the local clock before
verification and again at authorization and output. A clock rollback,
stale state or expired grant stops processing. No queue survives a
failed check.

The file sender alone requests the first wave while awaiting its final
ACK. Only the local control process at the destination can originate the
answer. A relay may export the return only after it has forwarded the
matching outward wave and applied the local extension. The source must
receive the entire answer before writing a grant to its file worker.
An incomplete exchange can leave some local deadlines extended. There
is no atomic commit across a partition. Without the final response the
sender stops at its old expiry. A denial cannot be reversed by a
second request in this one-round profile.
