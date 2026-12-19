# BOOTSTRAP-013 · Reacquiring time and state after process loss

## Scope and predeclared test

Can a relay recover after losing its volatile clock without falling back
to its old grant? In 012 the relay had continuous, exact time. Here a
separate eligibility process starts its monotonic clock at zero after
each forced stop. The BCP actors, handshake, original packet clocks
and links stay live. The process owns the persistent copy of signed
updates and a clock floor. Only the identity of the installed view
can cross its release gate. Time services can withhold permission but
cannot grant it. Trust the initial configuration, SQLite storage and
one local writer. Do not change any system clock or use a network, VM,
wallet or real credential. This is a bounded laboratory proposal.

Create two new deployments with 012 enrollment and votes, four distinct
clock keys each, and a fresh path via each of relays 3 and 4. Relay 3
gets all eight signed records in order. Withhold H5 from relay 4, then
offer H6 before H5. Use offsets 0, 3, 5, 6, 9, 13, 18 and 20 seconds.
At H5 withdraw 1 to 2 on deployment 1 and 2 to 1 on deployment 2.
Keep endpoints on H1. Use real signed BCP DATA in both directions and
verify delivered bytes. Hold the first H1 ticket until H2 as in 012.
Renew routes at 3000, 8100, 13007, 18000 and 22000 ms. No route loss
is expected. Process control events before refresh and probes.

## Boot and timing assumptions

Every boot starts closed. Never recover the clock anchor from disk.
A new random request binds the profile, relay and nonce. The four
separate local processes sign model UTC intervals and an observed
registry height and identity. The driver supplies their time inputs.
Require three or four unique signatures agreeing on the head. Allow at
most one erroneous time among otherwise correct suppliers. Bound each
interval at receipt by adding the whole round trip to its upper end.
Take the smallest enclosing interval of all nonempty intersections
of all but one supplier. Advance both ends with elapsed monotonic time.
The local clock has zero rate error within a boot. Refuse clock rollback,
excessive round trip or lease age, and an interval below the saved lower
floor. Commit that floor and the greatest accepted time attestation before
any use. This rule assumes honest durable storage and a correct source
of fresh challenges. A signed statement cannot prove true UTC.

Only release DATA when the complete installed registry head equals the
highest known signed registry statement and the current time sources'
head. Never lower a previously attested height. Require the entire UTC
interval inside the grant's half-open 4500 ms validity interval. Combine
this with the existing BCP checks. Recheck on transmission. Preserve
blocked attempts separately from policy refusals.

## Measurements

- On each path start with exact H1 and H2 reports. Kill the eligibility
  process while H2 is usable. Require a cold refusal, refusal of the
  previous round's signatures, too few replies, incompatible intervals,
  and a clock behind the saved floor. Restore from three consistent
  suppliers and one outlying time, then test elapsed time without a
  new reply.
- Confirm H3 and H4. Test an excessive round trip and a differing
  report of the latest head. Restore normal exchanges. At H5 all time
  sources report the withdrawal. Kill the process again. When H5 is
  missing, a fresh report of H4 must not reopen that path. The path
  with H5 must still accept only the permitted direction.
- At H6, kill the process after the H6 observation and before repairing
  the gap on relay 4. Check the persisted target and the cold gate.
  Offer H5, then H6 again. Only full recovery can reopen the allowed
  direction. Run the same restarts on relay 3 as a control.
- Set an upper time bound exactly one millisecond short of the H6
  deadline at 17489 ms. At 17490 the upper end reaches 17500. Stop even
  though the model's exact clock has ten milliseconds left. Confirm
  H7 and H8, and probe at 24499 and 24500. Publish the exact event
  list with the code before collection.
- Save public frames, challenges, responses and decisions. Replay with
  Python and a separate Go evaluator. Verify the signed registry and
  BCP packet evidence using the earlier public verifiers. Repeat with
  new keys and fresh nonces. Record any mismatch or failed collection.
  A public trace cannot prove process termination, physical delivery,
  absence of other traffic, or the age of an external clock.

No host reboot, actual power loss, storage rollback, independence of
clock operators, civil time accuracy or release eligibility is claimed.
