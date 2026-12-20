# INTEROP-008 · Stop a forwarding process mid-transfer

Run a separate local experiment after the [Ethernet repeat](linux.md).
Keep the [isolation and limits](linux-plan.md), file bytes, order, grants,
logical deadlines, two unchanged endpoint binaries and the six C relays
on each lane. Keep both earlier capture sets unchanged. Do not mix the
new evidence with the boundary-loss results.

## Intervention

Run just node 7 of the primary path as a separate child of the
unprivileged exchange driver. Give it only its own C relay parameters
and link keys, with no inherited network sockets or endpoint keys in
its setup. Require successful forwarding by that process before the
intervention. For every valid input wait for the relay to finish its
C validation and forwarding calculation and report readiness. Normally
the parent lets it release the output. At one fixed input, wait for
readiness with the correct input digest, then stop only that child
before it releases the frame. Require termination by signal 9, EOF
and no output for that frame. Do not restart the relay. Reject all
unexpected process exits, malformed replies, timing errors or other
forwarding failures. Preserve any partial evidence and stop the series
on the first discrepancy. Document a correction before another attempt.

- For `prefix7`, deliver seven chunks of the batch starting at 20,480
  to the receiver first. Require 29,440 stored bytes and no ACK for this
  batch. Stop the relay on the eighth DATA at offset 29,440.
- For `final`, require the receiver to finish its file and issue the
  digest ACK. Stop the relay on that first ACK at offset 40,961.

Capture every received frame, including the last one entering node 7.
Require no continuation beyond node 7 on the primary path. Only the
alternate may complete recovery. Check all grants, deadlines, retained
bytes, returning ACKs and the file reopened after exit as before.
The primary path cannot be reused after a partial forwarding operation.

## Predicted capture counts

| Sender | Trigger | Last group edges before stop | TX frames | TX bytes |
| --- | --- | ---: | ---: | ---: |
| Python | DATA | 4 | 319 | 398,813 |
| Python | ACK | 3 | 276 | 325,142 |
| Go | DATA | 3 | 318 | 397,395 |
| Go | ACK | 4 | 277 | 325,312 |

The 168 complete and four shortened groups must total 1,190 frames and
1,446,662 bytes in each of TX and RX. Match the input digest, direction,
hop, offset and termination report to each last ingress frame. Require
all tap observations and per-interface counters to match, including
zero drops and no loopback traffic. Reject any other truncation.

The driver still supplies the timeout event and logical clock. This is
a real interruption of one software forwarding process in an isolated
container. It cannot establish physical link failure, independent
administration, autonomous detection or wall-clock convergence. The
captures alone cannot establish what stopped the relay.

## Preparation note before any transfer

The initial image check at `e465ad5a910efda7c82bbdd51a1afda3697ac87b`
reported that the earlier local runtime image was absent. No container
started and no capture archive was created. Rebuild the runtime from the
same minimal STACK-002 source context and check its ID immediately before
launch. Keep the two previously hashed ARM64 binaries, driver, scenarios
and predicted counts unchanged. Record the runtime ID with the result.
