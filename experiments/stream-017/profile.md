# Proposed bound for a local IXB2 grant

This profile is experimental. It preserves BCP 0.2's
[integer-second age test](../../docs/proposals/bcp-0.2/README.md)
and existing Ethernet bytes. A trusted local reader supplies a verified
packet checkpoint C and latest checkpoint L. Their timestamps are
authenticated UTC seconds. A route, grant, clock sample, endpoint
command or partial view alone conveys no registry authority.

## Clocks and lifetime

Use one continuous monotonic clock and independently trusted UTC.
Read the monotonic clock first, then UTC. Represent the pair as
integer nanoseconds M and W. The Python seconds adapter truncates each
nonnegative input to nanoseconds. Maintain these values across reads,
route renewals and new openings in the same time domain.

- Keep first, previous and largest observed offsets W−M. Refuse a
  monotonic reversal or an offset change of more than 5 seconds from
  either the first or the previous sample. Losing time trust closes
  the reader. A reboot needs a newly trusted clock and a verified read.
- Check both headers as usual, including at most 5 seconds into the
  future. The last acceptable whole UTC second for a header with
  timestamp S is S+1800. Use the smaller timestamp of C and L.
- Let P be the largest offset so far. The first excluded local
  nanosecond is `(min(C.timestamp,L.timestamp)+1801)*10^9 - P`.
  Equal or later times give `STATE_STALE`. Do not reset P on a
  repeated or newer read. Retain the earlier cutoff for an old C even
  if L advances. A new complete pair may have a later cutoff.
- The permission issuer rounds the remaining interval down to whole
  microseconds at the worker's fixed time origin. For a common origin
  O in nanoseconds, H is the smaller of 190,000,000 and
  `floor((cutoff-O)/1000)`. Do not open with H ≤ 0. Provision both
  lanes with that upper bound before issuing any grant. Never copy a
  monotonic timestamp from another clock domain.
- Independently check registry availability and current authorization
  at every use. A failed mandatory read, earlier local deadline,
  withdrawal, lost session or loss of time trust still stops use.
  A higher clock offset may shorten the bound. Previously issued
  leases cannot override the reader. The controller must stop and
  discard pending work on invalidation. An isolated worker can enforce
  only the deadline it was provisioned with.

## Interfaces for the experiment

Use the [STREAM-014 setup](../stream-014/README.md) with an aged
fixture checkpoint and the existing signed ROUTE refresh in both
directions. The controller may issue an extension only after
verification. It computes a bounded duration **before** proposing a
grant. It never rewrites an incoming grant. For an extension received
at time t, require `t < previous < until <= H` and
`until-t <= 4500000`. At setup use a positive initial expiry no
greater than either limit. Check `t < until` at input and output,
including an item held between them. A refused mutating operation
terminates the worker. Discard stopped relay instances and queues.

The opt-in local IPC modes `window-send` and `window-receive` use
the existing file initialization plus one additional top-level JSON
integer `hard_until` in 1..190000000. Both use the synchronous
[port commands](../interop-008/ports/) with nondecreasing `now` in
microseconds, without an autonomous start command. The first
unconfirmed group may retry on lane 1 under the original ACK deadline.
After a verified file, a receiver can compare an alternate retry for
at most seven seconds. The C entry point `ix_new_bounded` takes the
same limit as its last argument. `ix_current` is read-only. A caller
that sees a false output check discards the candidate and the instance.

The lab signs two projections using the [IXR4 layout](../stream-004/policy.py)
and public fixture issuer. The base binds the two ordered OPEN contexts
and the actual aged checkpoint. The withheld update is a new revision
with the forward rule disabled, version 2, and the original reverse
rule unchanged. Its timestamp is the simulated issue second. Verify
the fixture root, block hash, scope, revision and signature against
a reconstructed view. This is separate from transaction finality.
The ledger records the missing notice for offline audit only.

There is no new wire format, global epoch service or trust in Relcom.
Distributed clock alignment, durable time after reboot and deadlines
for independent registry delivery are outside this test.
