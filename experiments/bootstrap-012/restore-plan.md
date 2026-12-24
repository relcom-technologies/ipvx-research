# BOOTSTRAP-012 · Follow-up after route expiry

The [retained run](review.json) at
`bd1c2161a2dec559a3662dc86874a1b56e1fbba3` recorded 20 attempts at the
source without a usable route. The last eight of these occurred after
the relay had installed H8. In both second-deployment gap trials the
last route refresh was at 15000 ms, its inclusive deadline was 20000,
and the next ordinary refresh was only at 21000. H8 became usable at
20004. Waiting for the poll held up legitimate traffic.

## Intervention and controls

Reuse both recorded issuance schedules and all twelve update channels
with fresh keys. Keep the one-second polling rule. In a separate variant,
also let an installation trigger a signed route refresh when the relay
has verified complete active support and the previous route refresh is
**strictly older than five seconds**. No forced refresh on a gap,
incomplete support, expiry, blocked rollback or store reopen. Always
apply the normal four-second spacing. No change to signed timestamps,
DATA permissions, BCP or the first receipt.

Require the same update and eligibility histories. Check the original
packets and the new traffic with the public replay and both schedules
with the Go eligibility reader. Check each changed probe separately.
Expect the two restored directions to diverge at 20004 and 20005 in
both affected paths. The old permitted direction should deliver. The
withdrawn one should reach the relay and be refused. Expect no other
changed decisions. Report any departure. Retain the two affected full
records and their deployment chain, and the complete review with
hashes for the other paths. Run the variant again with fresh keys.

Separately enumerate all distinct interval permutations, five withdrawal
heights and three channels using only the verification model. Distinguish
authenticated grants, route absence, policy denial and stale releases.
Report remaining legitimate losses. The enumeration does not execute
the packet stack and has no probability interpretation. An immediate
in-memory advertisement here does not measure network convergence.
