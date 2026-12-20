# Paired checks on the signed exercise

## Procedure before comparison

Keep the first signed C results and the original signed task intact.
Add a separate, data-only supplement for a manufacturer. Use one pair
of edited copies immediately before each of the 3,853 original frame
events. Skip all 136 boots. First toggle bit 0 of the last octet of
the outer signature. Then use an unmodified frame with bit 0 of the
port toggled. Apply each edit separately to a fresh copy. Do not send
any frames. Keep the same schedule, registration, direction and keys.

Expect both copies to fail public verification. Require the C observer
to report a signature error and a link error respectively. Its complete
object representation and the entire 201-byte output must be unchanged
after each failure. Require the Python observer to reject each copy for
the corresponding reason without installing evidence. Compare all
original C decisions with the reviewed answer after inserting these
checks, including the 36 superseded replies and 26 session mismatches.
Require the original 10,113 signature checks in each original replay.
Report counts by kind and separate them from any control operations.

For the host adapter also require a modified task, premature EOF,
a corrupt last signature and extra bytes to stop with no answer.
Keep any failures and record the revised hypothesis before repeating.
This measures six kinds of observed frames with two edits per instance.
The changes cover only the outer signature and port. They cannot establish
the handling of all inner fields or constitute an independent implementation.

## Clarification from static review before the first paired run

An outgoing HELLO carries a broadcast destination. In this profile both
ports have the same registered source MAC and both neighbours are allowed.
The signed bytes alone do not identify which port sent the broadcast.
For this direction and kind only, replace the port edit with a toggle
of bit 0 of the last Ethernet source octet. Require the same link error.
Count these cases separately. This changes neither the original files
nor the first signature test. Do not claim that a port change by itself
must invalidate an outgoing HELLO.
