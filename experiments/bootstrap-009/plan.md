# BOOTSTRAP-009 · Recover the vote and stop the first packet

[BOOTSTRAP-008](../bootstrap-008/README.md) needed the local decision
file to survive a restart. In [STREAM-018](../stream-018/README.md)
the recipient already had the file. Can the surviving witnesses recover
a later decision from a separate journal and can the relay apply it to
an authenticated first DATA frame before the receiver gets that frame?

## Fixed procedure

One local Unix host and operator. Use two fresh deployments, one for
withdrawal from 1 to 2, one for 2 to 1. Use the existing IXP3, IXE2,
IXB1, IXU2 and full BCP wire formats. Use four disposable witness keys
per deployment and four fresh device key pairs. Use simulated protocol
time, in-memory link sinks and local command pipes. Do not contact a VM,
use wallets, make transactions or send anything over a network.

1. Commission each fresh witness once, pinning the identity of its own
   separate append-only journal. The journal stores no signing seed.
   No implicit creation during recovery. Check all enrollment and local
   approval inputs before appending. Persist the journal before the
   local copy, and both before releasing any signature. Serialize
   competing writers even if their local copies differ.
2. Collect all four first votes. Test losing the local first decision
   with the seed and pin intact. Compare the restored vote byte for
   byte. Run a delivery control through relay 3 and relay 4, then
   hold one fresh first DATA at each relay in separate paths. No
   successor has yet been issued. Keep the two endpoint views at
   height one. The receiver must have no delivery of that DATA.
3. Withhold slot 1 for the first deployment, slot 4 for the second.
   Approve the successor separately. Kill the first remaining signer
   after journal sync before local append, and the next after local
   sync before reply. Require no stdout from either. For the last
   signer obtain a normal reply then remove both local approvals.
   For each, attempt the contrary valid decision **first** on restart,
   require refusal, then recover the approved vote and repeat it.
   Withhold the journal during a retry and require refusal even with
   a complete local copy. Preserve the seed and pin throughout.
4. Retain all four first votes. Assemble paired votes of the remaining
   three using the previous Go program. Check the original height-one
   identity and the new commitment. Give each relay its own envelope
   containing the same signed successor. Require refusal of the held
   item, empty queue and no delivery. Check a fresh request in the
   withdrawn direction and an allowed request in the opposite direction.
   Record the controls at the same protocol time as the release attempts.
5. Discard disposable private stores, then check both sets with the
   earlier Go and Python readers. Verify retained public frame evidence
   separately. Retain the first outcome, including any failure. Changes
   after failure require a recorded explanation before repeating.

Also test competing processes with different local copies, malformed,
foreign, incomplete and unavailable stores, an invalid quorum and failed
synchronization. Reject without a vote. Do not count test doubles as
physical crashes or treat a signed transcript as proof of event order.

## Interpretation

Assume a uniquely selected, intact and honest journal and trusted local
administration. A process kill does not model power failure. Loss of
the key or commissioning pin, simultaneous rollback of both stores,
an alternate signer with a copied key, independent custody, physical
links, elapsed time to finality and cache invalidation remain open.
This exercise grants no network admission and makes no release decision.
