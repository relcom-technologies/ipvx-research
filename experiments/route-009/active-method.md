# ROUTE-009 · Active two-port WebAssembly router

## Before trials

Start from [the in-guest reader](portable-method.md) at
`1429eef442c759778478dfba10eaf9b8e9560ce1`. Use the original
[port v1](port-exercise.md), [clarifications](port-notes.md) and
[unchanged queue and reviewer](port-review.md). Only trusted local
builds, synthetic test identities, local pipes, no live interfaces
or services. Use Zig 0.14.1 and the existing C reader, checked
observer and session state. Keep the passive build and public
exercise archives unchanged.

The port adapter handles process lifetime, local test key storage,
nonce entropy, public roster and event transport. The guest must
derive the checkpoint, bind the local public signing key, verify
ingress, manage the link state, apply clocks and credits, construct
each output frame, sign it with the standard library and check the
result before returning it. No calls out from WebAssembly. Retain the
256 KiB linear memory limit and a 128 KiB stack reserve. Preserve the
per-history bounds on proofs. On restart supply the same test keys
and check the saved checkpoint in a new process. Restore no sessions,
sequence state, previous traffic or cached paths. On a stale ROUTE
after recovery, check the adjacent signature before reporting a
refusal. A missing historical proof can never admit traffic.

This is a fixed two-port path. The endpoint chooses among alternative
paths. The transit router can extend a permitted announcement only to
the other configured port and forwards by the signed path in the
packet. No general routing cache or multi-path ranking is claimed here.
Limit the trial to the original queue clock and its fixed view.

## Expected outcomes

Use five schedules in order (single, passive, cross, answer, both)
with the pair assignment for each of three placements. Start with
two WebAssembly routers, then WebAssembly at 7 with Go at 13, then
Go at 7 with WebAssembly at 13. Keep 40 Python nodes in each case.
Retain the first outcome before changing source or repeating a failed
comparison. State a revised prediction ahead of a retry. Record build
stops separately. Require no repeated public key across the trials.

For each placement expect 5,452 frames, 11,721 events and 280 samples,
six confirmed process replacements, ten clean final exits and thirty
completed request and receipt exchanges. Compare every normalized
trace and readiness digest with port v1. After process exit review
the public recordings independently of the live summary. Match the
link between 7 and 13 in both directions to the latest delivered
confirmation. Expect nine transmitted confirmations, three omitted,
six accepted, and three omitted announcements after restart per
placement. A queued receipt followed by omission is not delivery.

Report module bytes and digest separately from linear memory. Keep
the host outside this budget. Record no keys other than public ones
in evidence. Use fresh private temporary directories for test key
storage, removed on exit. This is a functional comparison under one
operator on a simulated clock. Physical routing, unrestricted inputs,
independent implementations, cross-operator acceptance and a live
registry remain open.

## Supplement before delayed delivery

Keep the first compiled active image from
`a4941186d43f960ab8e64f8a89f39e8c03ddf127`. Use each of the same three
placements for the [18 late schedules](late-exercise.md). This is
a separate population from the five omission cases. Do not copy
or edit a frame. Delay exactly one original CHALLENGE or CONFIRM
until a new attempt is pending, a successor is installed, or
traffic has resumed. Each delayed reply remains within its public
proof lifetime. Preserve the first result and any failure.

Use the existing single-placement [reviewer](late_review.py)
after the workers exit. Compare all 18 normalized histories per
placement against the Python baseline and the stored delay results.
Require one superseded reply per trial, unchanged probes and
readiness, final agreement, and all four post-restart transit packets
on the successor. Require 324 completed exchanges in 54 trials,
4,536 distinct public keys, 72 confirmed replacements and 108 clean
exits. WebAssembly should receive the delayed reply 36 times and
Go 18 times. Keep all recorded file digests. Wall-clock timeouts are
only for the harness. No timing inference or general loss guarantee.
