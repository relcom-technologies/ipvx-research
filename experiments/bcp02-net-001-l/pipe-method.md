# NET-001-L · Interprocess publication exercise

## Scope and first-run plan

Use base `3d2364af7b5eb5bcb0fd85cf547d68e68b026f89` and the
[standalone Go reader](publication.go) with SHA-256
`a5ef7426f3dc0ba4309bb4b46c4e8af79dffb4da3c3b5f9be80db6fdcb96dcd5`.
Preserve that source, its stored input and its original build. The new
exercise extends the [transcript](../../data/reader-exercise/publication-exercise.md) to three real
local pipes. One disposable [Python publisher](pipe_fixture.py) owns
the writer ends and one unlinked marker file. Start a child for each
reader. Give it only its own pipe read end, one read-only marker
descriptor and private test controls via stdin and stdout. Drop the
parent copies before publishing. No live service or network. All
keys, state, policy changes and clocks are local test inputs.

Exercise one Go recipient in each of the three positions, then three Go
recipients. Other positions use the existing Python PipePort. Run the
same cases with new publisher keys. Compare every result within and
across placements. Retain the first compact report with public keys,
actions, outcomes and input hashes. Record any failure and the revised
hypothesis before another trial. A process close is observed by the
controller. This is not a wire capture or independently operated test.

* Request state before the first publication and after each of three
  writes while each subsequent marker is empty. No state may be used.
  Read the initial, reverse-withdrawn, edge-withdrawn and rotated
  snapshots of the local contract cycle. Force the three updates at
  five-second intervals. With the original point expect both directions,
  forward only, neither and finally KEY_REVOKED on both. With the newest
  point after rotation expect POLICY_DENIED in both directions. Force
  an unavailable mandatory read, await publisher exit and check the
  later transition from STATE_UNAVAILABLE to STATE_STALE.
* Pause all three readers at the second marker check, publish the next
  state, then resume them. The earlier view must not escape. The next
  request must consume the update. Separately leave two publications
  queued across a withdrawal and request both checkpoints. Verify a
  missing requested point and a missing saved point separately.
* Take two clock samples straddling a six-second lease and a header
  expiry. A lease is valid at exactly six seconds and unavailable one
  nanosecond later. A new publication can restore a temporary lapse.
  Force an offset change outside the allowed range on the second sample.
* Close the source after a stable publication. In separate cases stop
  this fixture's publisher after write one, two or three of an update.
  No receiver may return an earlier permission. Check a delayed first
  read with a queued record already outside its lifetime.
* Exercise the eight-record bound and the nine-record refusal when the
  local FIFO accommodates the complete burst. Determine capacity by a
  local nonblocking probe before those cases. A capacity limit must be
  reported, never counted as a passing burst. The scheduler may publish
  a repeated head without renewing the probe tick.

The Go side uses standard Ed25519 verification, independent descriptor
checks and non-consuming readiness checks. Use both the assigned time
on entry and the assigned time after processing. Passing control messages
does not measure latency. A permitted path is a state decision only.
No frame, chain transaction, registration, independent operation or
adoption follows. The profile remains proposed.
