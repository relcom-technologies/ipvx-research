# ROUTE-005 · First observations

The [procedure](README.md) and public parameters were recorded in
`1b05441ccd414bf2f31e8752a09589b415a8ed71`. The worker, supervisor,
offline protocol replay and Go verifier were recorded in
`56d889c58a6f5adebf595396fe376482d530426b`. That revision clarified
that the loopback test measures traffic irrespective of the link's
administrative state. The file and schedule checker was added during
analysis. No failed trial or retry preceded these observations.

On 19 December 2026 three fresh local containers ran on Linux ARM64,
using Python 3.12.16 and cryptography 50.0.2. The local image ID was
`sha256:fdf42160aec1f72aa7fd2efcd57bffeba5fcb1576de14852b25a00fac0effc7c`.
Each run started 42 distinct worker processes and 52 sessions.
All 252 public keys were distinct. Each run used a new public test
checkpoint. Each endpoint generated and retained its own private keys.

| Run | Last setup RX (s) | Wave 1, 2, 3 to last RX (ms) | Suppressed exports | Total frames | Frame bytes | Exchanges | Refusals |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| [full](evidence/full/report.json) | 2.911871 | 50.116, 44.516, 29.331 | 0 | 648 | 555,636 | 6 | 2 |
| [primary](evidence/primary/report.json) | 2.902159 | 53.062, 40.462, 41.556 | 9 | 609 | 517,218 | 6 | 2 |
| [both](evidence/both/report.json) | 2.902958 | 39.613, 29.934, 40.046 | 18 | 542 | 437,388 | 4 | 4 |

Wave times start at the scheduled send and end at the last receive
event before processing. They measure propagation in a local scheduler.
They do not measure convergence between operators or detection time
after a failure. The first attempt following omissions was scheduled
2.75 seconds after the second wave began. The last two columns count
initial DATA decisions, one per source per round. Each of the 16
completed exchanges carried 208 plaintext bytes across seven links
and returned a separate authenticated receipt over seven links. The
time from DATA choice to local receipt acceptance ranged from 14.915
to 35.669 ms. No transfer or retry took place for the eight refusals.

## Why the decisions changed

In the second wave the test withheld 9 or 18 individual exports **after**
the suppressing routers admitted the inputs. Missing suffixes reduced
the number of advertisements across the network from 136 to 97 or 58.
The interfaces stayed up. The [first](evidence/primary/node-1.json)
and [second](evidence/primary/node-2.json) endpoints each selected
the cheapest of the six remaining paths at cost 14, for DATA and
separately for the receipt. With both branches affected, each source
recorded zero candidates and issued no DATA. Wave three restored twelve
paths and cost 7 in every run. When all refreshes stopped, all six
sources across the three trials again had zero candidates.

As a control, the [offline checker](protocol.py) cloned the candidate
cache and sessions at each fallback or refusal. Extending only the local
retention deadlines to the decision instant recovered twelve candidates
and cost 7 at every such choice. The registry, session lifetimes,
advertisement UTC bounds, connection, payload size and clock stayed
the same. This distinguishes stale local information from an authority
withdrawal. No live participant received an extended deadline.

## Limits of this evidence

The 1,799 Ethernet frames agreed with both sides of each transfer,
the passive captures and the packet and byte counters. No drop or
loopback traffic was recorded. The [Go verifier](../interop-001/goreceiver/route_five_test.go)
and Python replay independently checked public protocol material,
application choices and signed endpoint reports. The C99 parser
checked framing. Private keys never enter the evidence, so the two
replays can check the signed delivery claims against the known test
messages but cannot decrypt the captured ciphertext.

A single team provided the code, including the Go checker, worker tests
and capture tools. A single operator provided synthetic identity, clock,
roles, a fixed directed export policy and a common Linux kernel.
Independent provisioning and administration, dynamic policy changes,
general topologies, bulk renewal and sustained operation across unsynchronised
machines remain open. No public network or release test was performed.
