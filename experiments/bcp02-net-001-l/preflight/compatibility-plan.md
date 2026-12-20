# NET-001-L · Checkpoint responses and delivery across windows

## Scope and predictions

Use only public source code, the pinned REG-001-LC records, the archived
18 December trace and synthetic inputs. No DNS queries to the stand or
checkpoint services, no client startup, no chain access and no transactions.
Retain all prior decisions and capture failures as observed.

1. Trace the JSON shape and meaning of the second pinned response in the
   Checkpointz v0.32.0 source. A finalized checkpoint served as a bundle can
   agree with the first header even when its envelope omits metadata. Check
   that the existing strict screen cannot accept such a response. Compare
   explicit endpoint contracts offline. Do not silently supply missing flags,
   relax the first header, change source URLs, change prior measurement
   records or infer the live software version. Separate the proposal from
   any authorization to run it.
2. Drive the real observer, run 6 binding and light adapter through four
   synthetic readiness windows without replacing the deployment read.
   Anchor at the first finalized execution height minus 64. Cover a moving
   first height, a repeated block, following progress and a failed fourth
   read. Count bootstrap and probes separately. A repeated block saves one
   ancestry lookup but does not refresh its timestamp.
3. Check the original trace digest before reusing its timing. Replay the
   three completed windows and failed fourth with the complete three-node
   fixture, three signed pipes and one marker. Distinguish the old
   deployment-only elapsed times from additional simulated cost. Check
   publication and first use on both sides of the next poll and six-second
   limit. Show what happens to a reader that stops draining during idle time.
   Do not allow old state after the recorded failure. Never treat inferred
   timing or a synthetic transfer as a measured network result.
4. Bind the report to the trace and sources. Preserve all outcomes and
   state which decisions remain open for the operator. Test offline under
   the existing workflow. No change to lifetime, chain or trust anchors.

## Follow-up after a974d350

When R did not read two records, its oldest unread entry failed the time
check despite a newer record in the pipe. Keep that refusal. Test an
independent one-second service timer in each node's serial event loop.
The timer must work without packet input. It may inspect a descriptor but
only the existing core can validate and commit a snapshot. Check a timer
that fires after a pipe write but before the common marker. During that gap
the old view must remain unavailable. Make no new RPC and do not skip a
sequence or move a signed deadline. A suspended process, a time error, the
writer's exit or the fourth read failure must never allow stale delivery.
Report clock phases as simulated. Do not prescribe an implementation timer
as a requirement for IPvX on the wire.
