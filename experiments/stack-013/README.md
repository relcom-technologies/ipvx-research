# STACK-013 · Observe the relay queue on isolated Ethernet

## Question

[STACK-012](../stack-012/README.md) counted writes into memory. Does
the same relay with an actual send call on a **virtual** interface
withhold the correct frames on a receiving interface? Can the destination
still decrypt a permitted packet following loss of an installation receipt?

## Procedure recorded before measurement

Use one disposable Linux ARM64 container at a time, no external network,
no host mount, read-only root, 1 CPU, 384 MiB of memory, 48 processes and
a 96 MiB temporary volume. Allow only NET_ADMIN and NET_RAW to set up
the four private veth pairs from [STACK-002](../stack-002/README.md).
Check that they have no IPv4 or IPv6 addresses and there are no routes.
Only A to S and S to B carry traffic. R's links remain idle. Pass
prebound Ethernet descriptors to a child that drops its effective,
permitted and inheritable capabilities before running the trials.
Give no Ethernet descriptors to either decision process. Check the
links again and remove them before reporting success.

A, S and B share one Python process and one operator. One separate
process holds the [BOOTSTRAP-006](../bootstrap-006/README.md) port
journal. Test Python first, then Go. Each case begins with a fresh
source, port and sessions. Use the same public D2 keys, clock, issuer
and [INTEROP-004](../interop-004/cases.json) histories 32 and 36 as
STACK-012. Installation of D2 for the packet fixture is separate from
the port decision. Forward only full BCP DATA from A through S to B.

1. Establish both sessions at T + 1, with T = 2000000009. S issues
   HELLO to A and then B. Each endpoint challenges S and receives
   CONFIRM. B announces a route to S, which advertises it to A.
   Send all eight setup frames over the two links. Setup is outside
   the DATA gate. No receipt packets follow a DATA delivery in this test.
2. Run the seven original cases in order, then two isolated deadline
   controls. Use the corrected [relay gate](../stack-012/gate.py).
   Keep source exclusion through the ordinary receive path and through
   the call to send. Test contention from a second open handle in both.
   A separate receiving socket and a capture socket must each observe
   the exact sent bytes. Verify every delivery at B, including decrypted
   content. On a refusal, require no destination write and no residual
   queue. For conflict, repeat the discarded ticket after recovery and
   again after another port restart.
3. Save a classic Ethernet PCAP per case with capture time from the host.
   These timestamps are independent of synthetic protocol time. Require
   all taps and receiving sockets empty at each case boundary and match
   packet and byte totals to both ends of all four veth pairs. Require
   zero kernel drops. Cross-check with the existing C decoder and
   independent Python and Go replay code. These checks share authorship.

| Case | DATA inputs at S | DATA outputs at B | Required outcome |
|---|---:|---:|---|
| install-before | 2 | 1 | No forwarding pending receiver recovery after exit 73. A fresh input passes after redelivery. |
| install-after | 2 | 1 | Same with exit 74 after commit and before ACK. |
| conflict-before | 5 | 1 | Only the first input passes. Discard the second ticket and refuse three more inputs across exit 73 and recovery. |
| conflict-after | 5 | 1 | Same after exit 74. |
| same-head | 2 | 1 | Advance the source sequence while keeping D2. Drop the old ticket and forward only the second input. |
| missing | 2 | 0 | Lose the source file after admission. Neither input passes. |
| expired | 2 | 0 | Advance to T + 1801 before checking the queued output and the second input. |
| limit | 1 | 1 | Send at the inclusive signed DATA deadline of T + 61. |
| late | 1 | 0 | Refuse at T + 62 even though D2 is current. |

There should be 72 setup frames, 22 DATA inputs and six DATA outputs
per port language. The first DATA in each case is issued at T + 1.
The extra three refusal inputs after each conflict and the new packet
after a same-head update are issued at T + 2. In the expired case
create the second input at T + 1 before moving the clock. Stop at
the first unexpected result, retain the available evidence and record
a revised hypothesis before retrying.

This establishes neither physical link behaviour nor isolation between
different operators. It cannot establish network-wide revocation timing,
support for a later registry height, power-loss safety, or a new EtherType.
No public network, production credential or live registry is involved.
