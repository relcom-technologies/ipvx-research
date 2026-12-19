# ROUTE-009 public router trial

## Scope fixed before implementation

A team should be able to participate in the routing model with a program
of its own. The first exercise for a device tests a local attempt slot.
This trial requires actual signed BCP traffic and recovery between peers.
It measures an experimental interface to the queue, separate from the
IPvX wire format. Do not grant the participant access to the queue's
private keys or provide our router source in the implementation task.

Retain the [five schedules](../route-008/README.md) and the [existing
trace digests](mixed-results.json). The participant runs 7, 13 or both.
The other 41 or 40 devices, including both endpoints, run in the Python
queue. Use JSON lines over local pipes. Do not add a facility for receiving
or launching third-party code. The participant controls its own side.
A reviewer accepts a bounded public data file only.

1. Supply a versioned interface, registry layout, sample checkpoint,
   routing policy, message layouts, signing inputs and public timing rules.
   Separate the implementer inputs from the comparison code and answers.
2. Use fresh registrations for each trial. Require the exact assigned
   nodes and valid BCP frames. The queue retains control of time,
   delivery, omissions and event order. Compare readiness and requests
   for discovery after each delivered input and local operation with
   a fresh all-Python run. Preserve the previous public frame checks.
3. For each of 15 trials, require the six completed exchanges, both
   endpoints' route choices, agreement of sessions on all affected
   links, and the original normalized history. A participant at a
   restarting node must forward two DATA and two RECEIPT frames after
   recovery. Require both neighbours to recover in the paired cross trial.
4. Save only public registrations, frames and event observations in
   the local evidence file. Replay it in a separate invocation, without
   any participant process. Bind the mode and assigned nodes to the
   reviewer's request. Require the same result and evidence digest.
   Check rejection of missing, malformed and inconsistent records.
5. Exercise the interface with the existing project Go routers. Reuse
   the [process test](process.md) for the local controller's own exit,
   identity and state checks. Expect 20 initial Go children, 12 forced
   exits, 12 new children, 20 final exits and 90 completed exchanges in
   a full set. Distinguish OS observations from a participant's own
   acknowledgement of a stop.

One operator controls the reference trials. A data replay cannot prove
who wrote or ran a program, its internal checks, its OS process lifecycle,
or actual performance on physical links. None of these trials substitutes
for the independent IPvX 1.0 acceptance exercise.

## First archive replay

The first live and data-only trials from the checkout completed all 15
cases. The first run using the unpacked reviewer completed node7/single
and then the host refused to create the Go child directory for
node7/passive due to insufficient disk space. The queue saw EOF before
registration and refused the missing input. That run supplies no full-set
result. Check free space and repeat all 15 cases using a dedicated
temporary directory without changing the protocol or acceptance checks.
