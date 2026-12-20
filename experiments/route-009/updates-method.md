# ROUTE-009 · Local decisions on signed frames across a registry update

## Method fixed before the comparison

Baseline `64bad9da4bed5de0f15565213c52f5c5490963a1`. The [existing public port](port-exercise.md)
uses a static registry. The [publication task](propagation-exercise.md)
predicts full-path results from a schedule. Give device authors a separate
[local exercise](updates-exercise.md) with only the signed input frames
and local snapshots available at two routers.

Use all 512 schedules in the [recorded publication series](propagation-method.md).
The global outcomes of these recordings were already known before
designing this comparison. Verify each recording and its effective
contract input with the public replay. Extract a fresh independent row
per observer at nodes 8 and 14. Include handshake evidence in both
directions, incoming ROUTE and transit frames, plus one explicit local
installation. Sort by local time with installation first on ties.
Give neither router the actual outgoing transit frames, decisions or
remote journals. Use an isolated local Go receiver with its existing
signature, session and policy checks. Preserve its first output before
comparison. Use a separate reviewer answer built from the full verified
recordings. For every FORWARD require the actual signed next hop.
For a denial require no outgoing copy. Repeat with a different set of
signed recordings of the same schedules and compare normalized answers.
Retain negative results and state a new hypothesis before repeating.

Expect 1024 observer histories with 6144 handshake observations,
4096 incoming ROUTEs, 968 DATA and 728 RECEIPTs. Predict 1664 permitted
transit hops and 32 local refusals, divided equally between DATA and
RECEIPT. Check where the refusal moves when the local update coincides
with reception or follows it by one microsecond. Verify task separation
and compare every answer byte. Project Go and Python implementations
share one operator. This compares local decisions, without measuring
active forwarding by the observer, production clocks or live finality.
