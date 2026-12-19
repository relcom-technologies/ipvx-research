# IPvX ROUTE-009 device exercise, version 1

Implement the local pending-attempt rule using the data in this directory.
Work offline. Save the first answer, source revision, compiler or firmware
version and equipment description before comparing results. All numbers below
are single unsigned octets. Offsets and port indices start at zero.

Each configured port has exactly one neighbour and at most one outstanding
attempt. A successful HELLO transmission sets the expected reply to CHALLENGE
(2), bound to the 32-byte initiator nonce. A successful CHALLENGE transmission
sets it to CONFIRM (3), bound to the 32-byte challenged session identifier.
Only the latest actual transmission applies. A suppressed send has no effect.
The existing installed session stays usable under the ordinary policy while
a new attempt is pending. This exercise begins after peer authentication
and port association. It supplies local operations, with no wire traffic.

## Input

The first 32 bytes of task.bin identify the exercise. They equal SHA-256 of
the exact bytes of START.md followed by task.bin from offset 32 to the end.
Copy that identifier into the answer. Process the remaining data sequentially
as 35-byte records. The first is a reset.

| Offset | Width | Meaning |
| --- | --- | --- |
| 0 | 1 | Operation |
| 1 | 1 | Local port, or configured port count on reset |
| 2 | 1 | Expected reply type, zero on reset |
| 3 | 32 | Opaque binding in original byte order, all zeros on reset |

| Operation | Rule |
| --- | --- |
| 0 | Reset. Set the port count to the specified number from 1 through 4. Clear every slot, including unused ports. Return 1. |
| 1 | Start. Replace the selected slot with this reply type and binding. Return 1. |
| 2 | Check. Return 1 exactly when both the type and all 32 binding bytes match the occupied slot. Preserve the slot. |
| 3 | Complete. A matching slot and successful ordinary session admission permit completion. Admission is assumed for matching records in this exercise. Clear that slot and return 1. A mismatch returns 0. |

Ports at or above the configured count return 0 for operations 1 through 3.
All refusals preserve every slot. Changes affect only the selected port except
on reset. A check may occur several times before completion. Compare bindings
as bytes, including zero bytes. There is no ordering relation between tokens.

## Answer

Return one binary file. The 32-byte identifier is followed by one 133-byte
record per input operation, in the same order. Each record contains the
one-byte result (0 or 1), then the state **after** the operation for ports
0, 1, 2 and 3. Each slot contains the reply type followed by its 32-byte
binding. Encode empty and unconfigured slots as 33 zero bytes. There is no
padding or trailer. The template supplies the identifier and reserved space
filled with 255. Replace all placeholder records.

Use SHA256SUMS.txt to check the files before starting. The inventory uses
lowercase SHA-256, two spaces, a filename and a line feed. A match tests
local slot behaviour. Signature verification, time, network delivery and
peer authorization are outside the supplied operations.
