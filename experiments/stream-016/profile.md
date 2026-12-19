# A local release barrier for one IXO3 pair

**Experimental.** Use the [IXR4 record](../stream-004/policy.py)
with the packet checkpoint of the [site fixture](../stream-014/sites.py).
The [renewal scope](../stream-015/profile.md) pins the original pair.
The same initial snapshot and ordered IXO3 contexts provision all
eight participants. A local projection cannot grant permission by
itself. There is no live registry or new wire format here.

## Local state

1. Verify the signed base under the public fixture issuer, source,
   profile, original packet checkpoint and two ordered contexts.
   Check the projected rules against the locally reconstructed
   connections. Pin the latest checkpoint and the exact signed bytes.
2. On input check both directions and the applicable authorization
   deadline. Authenticate an incoming ROUTE through BCP or an IXB2
   packet through the relay. At an output barrier keep one pending
   item. A ROUTE has no export or extension yet. An IXB2 candidate
   has consumed the relay sequence but has no egress. Report only
   the input hash, the candidate hash if any and local elapsed time.
3. Reconcile one local observation. An identical signed base can
   confirm the current bytes without reinstalling them. Never treat
   this as a fresh clock, grant, new round or recovery from a newer
   revision. Accept a successor only after signature, predecessor,
   scope and order checks, reconstructing the corresponding synthetic
   registry and verifying the resulting checkpoint. Invalid or
   inconsistent input terminates processing without release.
4. Re-evaluate the exact DATA and ACK rules at both sizes in the new
   view. A denied direction stops both. A different checkpoint also
   invalidates a queued item whose rights still match. Only a
   matching view with both rights, the same opening, current neighbour
   sessions and a live local clock can proceed. Recheck at output.
   Destroy denied candidates. A subsequent input must encounter the
   updated decision even if the C instance retains an unexpired lease.
5. The holding relay samples its clock on receiving the projection
   and after reconciling it. Compare these with the observer's dispatch
   and reply samples using the recorded start offset. The independent
   replay checks the pending frame, projection, timing, exported bytes
   if any and each participant's final revision.

## Delivery status

No timeout or local refusal can undo a prior write. A final digest ACK
accepted before expiry confirms delivery. Without a full renewal the
sender stops at its initial expiry. If renewal succeeded and the final
retry still has no authenticated ACK, the sender reports
`unconfirmed` once at the earlier of grant expiry and the retry
deadline. It never reports `done` in either case. The sender does
not infer a policy change from silence.

The barrier orders observations in one process. It does not force the
latest global revision to arrive. A missing update may leave traffic
authorized by a participant's last observed state for the remainder of
its authorization. The experiment measures one bounded round. It does
not establish a global cutoff across repeated renewals or partitions.
