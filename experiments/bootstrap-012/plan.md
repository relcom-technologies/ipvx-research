# BOOTSTRAP-012 · Decisions during operation

## Question

Can a relay and a separate reader follow signed renewals whose times and
withdrawal height were not supplied at commissioning? Distinguish a missing
route at the sender from a stopped packet at the relay. The prior
[fixed sequence](../bootstrap-011/README.md) cannot answer this.

## Procedure before collection

Keep the BCP core, earlier profiles and experiments unchanged. Use two
disposable deployments with four local signing workers each. All devices
and permissions are synthetic. One local controller selects actions. No
network, real account, wallet, live registry or hardware is involved.
Sign the same body format as in 011, with the same masks and links to the
preceding identity. Workers bind to local pins and enrollment only. For a
new vote check the public prefix and retain local decisions across process
changes. Test duplicate, conflicting and out-of-order requests separately.
Assume honest persistent storage and an exact model clock.

At zero sign H1. At 3000 ms sign H2 and discard the old held DATA as
stale. These are fixed controls. After each of H2 through H7 draw the
next interval without replacement from 1, 2, 2, 3, 4 and 5 seconds.
At each issuance H3 through H7, if still allowed, withdraw the selected
direction with probability 1 / (8 minus current height). H7 must
withdraw if none did. Keep the withdrawal through H8. Withdrawal is
1 to 2 on deployment 1 and 2 to 1 on deployment 2. The distribution
defines coverage constraints, not an estimate of Internet behaviour.
No future time or decision is an input to the relay, reader or signer.
A replay can reconstruct signed decisions but cannot prove when random
choices were made.

Exercise both relays (3, 4) and three update channels for each deployment.
The endpoints retain H1. Use distinct sessions per path. Treat W as the
first withdrawal and N as the next signed statement.

- **direct** delivers all records at issue time.
- **late** delays W by 750 ms. All other updates arrive at issue.
- **gap** omits W until N arrives. Offer N first. At N + 1 ms reopen
  the checkpoint database. At +2 offer W. At +3 reopen again. At +4
  reoffer N. At +5 offer W as a rollback. The database is reopened
  while the BCP process and clock stay alive. No buffering of missing
  updates is assumed.

Use integer milliseconds from the same origin. On all paths attempt
both directions every whole second from 3000 through 24000 ms, at
24499 and 24500, at 749 and 750 ms after W, at offsets 1 through 5 ms
after N and at ages 4499 and 4500 ms of the grant immediately before W.
Always sample ages 4499 and 4500 ms in the sole five-second issuance
gap as well. This lets the driver probe before the following decision,
even when that decision turns out to be W. Deduplicate coincident ticks.
Process updates before route refresh,
then probe. At whole seconds only, refresh both routes at 3000 ms and
then whenever at least 4000 ms have elapsed since the last refresh and
the local relay has an active verified state. Retry on later whole
seconds. Use the existing five-second inclusive route lifetime and 4500 ms
exclusive grant deadline counted from signature time. Count a sender
without a route separately. Do not generate a substitute frame.

## Evidence and limits

Preserve first-run updates, event order, input and output frames, source
refusals and the review. Reconstruct the timing from signed data, check
the clock, replay BCP frames using the public reader from 011 and compare
every available delivery decision with a separate Go reader using only
pinned public inputs, received update bytes and observation times.
A query about eligibility alone cannot demonstrate packet delivery.
Reject changed bytes, ordering, outcome or missing observations. Run
the retained schedule again with fresh keys, compare outcomes and
check the Go reader against both. Keep a summary of the second run.

Expect no release on an incomplete chain, after expiry or in the
withdrawn direction after verified installation. Report any sends
after issuance and before notice, any loss of service in the permitted
direction and all discrepancies. Never count lack of a route as
successful enforcement. No bound on real delay, restart clock trust,
independent operators or IPvX 1.0 acceptance follows from this test.
