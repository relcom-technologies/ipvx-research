# NET-001-L · Comparing the signed state seen by a router

## Procedure fixed before comparing implementations

Start with revision `3d2364af7b5eb5bcb0fd85cf547d68e68b026f89`.
Use the existing publisher, one read-only marker per recipient, three
pipes, the Python [state reader](state_pipe.py) and the existing
[authorization checks](../../bcp/state.py). No network, wallet,
consensus service or external input. Never export private key material.
The generator must retain only public setup, signed records and requests.
The Go participant receives the [exercise](../../data/reader-exercise/publication-exercise.md)
without expected decisions, implementation sources, or test data.
Both participants are Codex agents under one operator. Freeze source
hashes and toolchain before comparison. Preserve failures and record
a revised hypothesis before repeating a failed trial.

1. For setup S, replay all 244 probes from the [pinned series](refresh_replay.py).
   Keep A=1, R=3 and B=2. Before readiness expect 8 unavailable requests,
   then 236 publications. Authorize both paths against each new tip.
   Compare each tip with the first checkpoint as well. Expect 199
   successes and then 37 stale decisions for these pairs. The four
   observed empty-selection spans are assigned as synthetic full costs.
2. For setup T, use the [local contract cycle](capture.mjs) with A=1,
   R=2, B=3. Drive four fresh fixture reads, initially active, then
   withdrawal of the reverse connection, withdrawal of the forward
   transit edge and rotation of A. Check both directions after each
   update using the newest and first points. Expect both, forward only,
   neither, then KEY_REVOKED on both for the first checkpoint paired
   with the latest. When both points already contain the new key, the
   two withdrawals remain and the expected refusal is POLICY_DENIED
   in both directions. Repeat with permuted identifiers
   and rule selection. Use synthetic times, independent of the archived
   probe series. Inspect all three receivers while the publication is
   pending. Require agreement with no grant in that interval.
3. Exercise the exact six-second use limit, the instant one nanosecond
   later, a fresh re-publication, a missing checkpoint and eviction at
   the ninth distinct checkpoint. Test an early wall correction and
   subsequent lag at the original header expiry. Also use a foreign
   signing key or selection, a changed signature, a missing record,
   a repeated sequence and an untrusted clock. A rejected record must
   not advance the accepted sequence.
4. Save the first complete public input and output once. Compare every
   output byte with a fresh Go process. Repeat with fresh ephemeral
   signing keys and require an identical decision stream. Check the
   first input again without the generator. Exercise selected negative
   transcript grammar controls separately. Use one scratch directory
   with a private Go cache. Delete both after verifying the evidence.

Scope is the local, stable-marker, single-record subset. No live chain,
traffic or independent operators. An ACCEPT result concerns availability
of a pair of views. Either direction can still lack permission. No
protocol change, approval, activation or readiness claim follows.
