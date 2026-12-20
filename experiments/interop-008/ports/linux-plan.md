# INTEROP-008 · Local Ethernet procedure

Record this plan before the first transfer. Repeat the [four exchanges](plan.md)
in the same order with identical application files and loss schedule on
Linux arm64. Use new public labels and nonces. Stop on the first failure.
Retain completed evidence and any partial result. Record the cause and any
correction before another attempt. The [original captures](evidence/results.json)
stay separate. This experiment is optional and outside CI.

## Isolation and path

Use only the existing [STACK-002 runtime](../../stack-002/ethernet.Dockerfile)
and [compiler](../../interop-007/compiler.Dockerfile) recipes. Record new
local image identifiers because the earlier local images were unavailable.
Build the existing C relay and Go peer before the run. Use a disposable
read-only container with no external network, no host mounts, no credentials,
no new privileges, a private temporary filesystem, at most 4 CPUs, 1 GiB
memory and 192 processes. Limit the driver to 100 seconds. Grant only the
two network capabilities required by the existing isolated Linux lab.
Use [ROUTE-003](../../route-003/fabric.py) to check isolation, create 52
virtual Ethernet pairs inside the container and clean them up. Reject IP
addresses, external routes or an unexpected active interface. Use MTU 1500.

Before each exchange prebind the sockets and separate taps for both
directions of the 14 selected links. The exchange process drops its
capabilities before handling any frame or spawning the two peers. Leave
the peers and C relay code unchanged. At each hop, send the complete IXB2
frame over the corresponding virtual pair and require equal bytes at the tap
and the receiving socket. Feed the **received** copy to the next relay or
endpoint. Apply loss only after the seventh edge. Verify that no extra
frames are queued. Check interface counters before moving to the next case.

## Pass criteria

Reopen both files in both directions. Check the original plan's exact
counts, digests and deadlines. Verify byte-for-byte capture integrity,
including the returning ACK, using the existing Python and Node.js replays.
Derive the counter changes independently from the captured headers and
lengths for all 104 interfaces per case. Require no drops, no changes
on unused interfaces and no loopback traffic. Expect 1,204 frames and
1,457,778 bytes on transmit and the same on receive, excluding capture
headers. Require all fixture links to be removed.

The supervisor still supplies logical microseconds, grants, application
metadata, both losses and the initial paths. The endpoint processes use
pipes to reach the link driver. Timing observations include serial local
orchestration. They are not measurements of network convergence, independent
devices, live authorizations or a real relay outage. Do not infer use of a
physical Ethernet network or the availability of IPvX 1.0.
