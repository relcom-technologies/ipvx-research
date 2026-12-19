# Follow-up · Deliver a complete state from a signed change and local evidence

In the first [comparison](review.json), early IXN4 stopped late sends
but temporarily stopped both directions. The original, immediately
delivered IXU2 had no observed reverse pause. Can we retain that property
when device keys and name evidence have not changed?

Repeat the [same two deployments, issuance, timing procedure and
bounds](plan.md) with new keys. Keep the original data unchanged.
H2 and H3 have identical device pairs and two identical name proofs
in this fixed fixture. An optional local cache retains the last
accepted full H2 frame. Test four simultaneous copies on each relay.

| Mode | Immediately after H3 is returned | After at least 700 ms |
| --- | --- | --- |
| full | Full H3 | — |
| cached | IXD4, local H2 available | — |
| notice | IXN4 only | Full H3 |
| empty | IXD4, previous frame evicted | Full H3 |

Reverse the dispatch order between deployments. Receiver initialization
can specify retention of the H2 bytes. It gives no future timeline to
the children. Wait for all four independent ready signals as before.

IXD4 carries the same 14-byte Ethernet header, ASCII IXD4, the one-byte
selector, a 32-byte cache hint and the existing 361-byte H3 certificate.
The hint is SHA-256 over ASCII IPvX/BOOTSTRAP-014/support, one zero
octet and the exact 556 supporting octets of the full update. The hint
and selector are untrusted. Remember the signed height before considering
the cache. Check the previous installed identity, complete certificate,
pinned device keys, name proofs, signed commitments and sequence.
Reconstruct and run the ordinary full update verifier and packet
checks. Retain the reconstructed frame and independently compare all
939 octets with the original. Never admit a grant on the hint alone.

If the cache is absent, remember the target and reopen the database
before any further probes, as in the notice path. Wait for a complete
update. Require a probe during the resulting pause on both paths.
On a successful reconstruction expect zero reverse refusals. Require
no withdrawn send after the first processed update or notice. Report
outcomes, all control bytes excluding private pipe framing, recovery
latency, sampled refusals and any late outputs separately. Verify first
evidence and repeat, without requiring identical timings or counts.

The cache miss schedule is an injected delivery choice. No receiver
requests a retransmission here. This experiment addresses one transition
with unchanged supporting material. It cannot establish how that material
should be refreshed in an independent network. Preserve any failure and
record revised conditions before retrying.
