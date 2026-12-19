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
