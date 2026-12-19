# STACK-012 · Guard a relay across a port restart

## Question

[BOOTSTRAP-006](../bootstrap-006/README.md) withholds an identity while a
decision is missing. Can an already prepared DATA frame escape from a
relay during that interval? Can a fresh, authorized frame pass after a
lost installation acknowledgement, with the original packet checks intact?

## Procedure recorded before measurement

Use a single local operator, synthetic UTC T = 2000000009, disposable
files and the public test credentials in [BOOTSTRAP-004](../bootstrap-004/generate.py).
No sockets, public interfaces, private operator keys or external services.
Build fresh A to S and S to B sessions for the second checkpoint D2.
Use the Python relay, its actual BCP packet processing and its Ethernet
output queue. Capture the outgoing frame with an in-memory sink. Verify
the hop, unchanged protected content, signatures and delivery at B for
successful cases. Session setup is fixture preparation outside the gate.

For each receiver (Python then Go) use slot 4, histories 32 and 36 in
[INTEROP-004](../interop-004/cases.json), with one fresh source and
port per row. Reuse the exact delivery rules from BOOTSTRAP-006.
Start by committing the certificate at T. Install D2 at T + 1. In
each conflict trial, verify one complete positive transfer and then
prepare a second outgoing frame before recording the conflicting
certificate at T + 2. Interruption applies to a disposable receiver
process only. It must exit with code 73 before commit or 74 after
commit and before acknowledgement. Keep the forwarding process alive.

| Trial in order | Required observations |
|---|---|
| Installation, exit 73 | Refuse a new packet pending recovery. Retry and allow a fresh packet once D2 is confirmed. |
| Installation, exit 74 | Repeat with the installation already on disk. A lost receipt by itself gives no permission. |
| Conflict, exit 73 | Refuse the queued frame and a fresh packet before redelivery. After replay and after another restart refuse both. |
| Conflict, exit 74 | Same refusals when the conflict is already committed at the receiver. |
| Same identity, newer sequence | Queue an output, deliver the original certificate as a new entry at T + 2 and acknowledge it. Discard that output despite identical D2. Admit a fresh transfer. |
| Missing source | Queue an output and move the disposable source database out of reach. Refuse both paths without recreating the database. |
| Expired state | Prepare a frame at T + 1. At T + 1801 require the receiver to refuse D2. Refuse the queued frame and fresh input. |

Require an empty transmission queue after a refusal. A refused ingress
must not call the BCP receiver. A refused egress must not invoke the
Ethernet sink or add a single byte. During a successful sink call,
attempt an append at the same source through a second handle. Require
exclusive access until the write has finished. Test the same exclusion
while admitting a frame. A busy append must report failure to its caller.
The caller remains responsible for durable retry.

Report counts and lengths separately from packet content. Fresh sessions
and encryption make exact packet bytes variable. Stop at the first
unexpected result, retain the failure and record a revised hypothesis
before another measurement. This test makes no timing claim. It does
not examine actual links, full relay restart, restored source snapshots,
multi-operator agreement, setup through the gate or height-three revocation.

## Results on 2026-12-19 UTC

The [procedure](https://github.com/relcom-technologies/ipvx-research/tree/4ad6ea5685365591a232042eec802e81573b3b22/experiments/stack-012)
preceded the [implementation](https://github.com/relcom-technologies/ipvx-research/tree/5d7aa1691341299e57bd0af1496806a3f99f6cd9/experiments/stack-012).
On macOS ARM64, Python 3.13.1 ran the source, relay and endpoints.
The separate decision process ran Python or Go 1.26.4. The two
[observation files](evidence/results.json) matched, SHA-256
`2a4b48f248ffefea041a3409fd9f5f62d332f913f89142f4e63a0a8f1bd71415`.
The [log](evidence/run.log) lists both runs. Repeating the procedure
with fresh sessions reproduced the same counters and decisions.

| Observation per seven trials | Python port | Go port |
|---|---:|---:|
| Calls admitted to BCP | 10 | 10 |
| Packets verified and decrypted at B | 5 | 5 |
| Bytes written to the sink | 5,135 | 5,135 |
| Distinct queued frames discarded | 5 | 5 |
| Further attempts with already discarded tickets | 4 | 4 |
| Ingress attempts denied before BCP | 10 | 10 |
| Extra bytes during refusals | 0 | 0 |
| Competing appends refused during admission and transmission | 15 | 15 |

Each permitted packet occupied 1,027 bytes on each simulated hop.
These lengths include the test Ethernet header, not a physical preamble
or frame check sequence. The payload after decryption matched the
original datagram. The [fixture](relay_fixture.py) builds two fresh
sessions and a signed route. The source and port operate separately
from the forwarding process's own preloaded D2 state. No external
interface was opened.

In a block record, `ticket` means that the harness presented a queue
key and `ingress` means it also tried a previously unprocessed packet.
The first WAIT_SYNC in each conflict trial cleared a real queued frame.
REJECT after reconciliation and after reopening prevented reuse of the
same discarded key. The source can independently refuse a known conflict.
The observed result is the combined decision at the relay boundary.
For expiry the harness created the input while the route was still
fresh and presented it at T + 1801.

## Relay rule under test

1. Hold the source lock while comparing its acknowledged sequence and
   digest with the local port at the trusted observation time. Refuse
   unless the allowed identity also matches the relay's verified head.
2. Keep the lock through ordinary admission. Associate a pending output
   with the source binding, sequence, digest, head, peer and exact bytes.
   Only this test relay may access its local queue. A ticket can name
   one output and gives no permission to transmit it.
3. At transmission, obtain a fresh observation and check the same
   binding. Keep exclusion through the sink call. Discard changed
   outputs, including one whose sequence advanced without a head change.
   Clear the queue on loss of trust or a failed observation. Propagate
   application errors. Check the clock even if a prior read succeeded.

The [gate](gate.py) is an offline integration with one relay loop.
The source is local to that loop. A lock contender here is a second
open handle in the same process. No guarantee covers a source restored
to an earlier snapshot, unsaved observations, queued bytes already
passed to a driver, physical links, or packets outside this gate.
These results do not replace the scheduled network measurements.

## Reproduction

Use macOS or Linux and the dependencies of
[BOOTSTRAP-006](../bootstrap-006/README.md#reproduction).
Run from the root with a local Go toolchain and the Python dependencies
installed. The command interrupts only its own disposable children.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/stack-012
python3 -B -m unittest discover -s "$lab" -v
python3 -I -B "$lab/exercise_relay.py" "$out/results" > "$out/run.log"
cmp "$out/run.log" "$lab/evidence/run.log"
for worker in python go; do
  cmp "$out/results/$worker.json" "$lab/evidence/results.json"
done
```

## Additional checks defined after the seven trials

The long T + 1801 pause overlaps several deadlines. It shows a refusal
before packet admission. A queue can also outlive a DATA packet or its
outgoing session while D2 stays valid. For this follow-up, hold D2
constant with the Python receiver. Prepare a ticket at T + 1 and try
transmission at T + 61 (the inclusive DATA limit) and T + 62 in
separate trials. Check loss of the outgoing session, replacement of
the local link identifier, and expiry of the monotonic session timer
with UTC unchanged. Require one verified delivery at the inclusive
limit and zero writes in each other trial. With two queued frames,
require both to be discarded on a change of source sequence. Preserve
any first failure before correcting the implementation.

The [first follow-up](test_pending.py) on the
[seven-trial revision](https://github.com/relcom-technologies/ipvx-research/tree/761ee563c98829872a91be5458297b29853efb4c/experiments/stack-012)
stopped at `test_expired_data_with_active_port`. At T + 62 the port
still reported ACTIVE and the gate returned SENT. The signed DATA had
expired at T + 61. This was a local sink write. Delivery at B was not
tested in this failing case.

Revised hypothesis before retry: in addition to the fresh port and
binding check, validate the queued DATA lifetime and the exact outgoing
session immediately before emission. Use both signed UTC and the local
monotonic deadline. Flush outstanding tickets if the source binding
changes. Run the same follow-up with these checks and repeat the
original seven trials.

On 2026-12-19 UTC the [corrected gate](gate.py) and
[follow-up cases](test_pending.py) delivered and decrypted the packet
at T + 61. At T + 62 the relay returned EXPIRED and the sink stayed
empty. Each session change returned SESSION_EXPIRED without writing.
An advanced source sequence cleared both pending frames. The original
seven trials with both port workers reproduced the recorded log and
result hash. These checks cover full DATA in the local test loop.
They do not measure time between a driver accepting a frame and
transmission on a physical link.
