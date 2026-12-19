# INTEROP-006 · Implementing a port from the distributed manual

## Procedure before comparison

Use the unmodified implementation kit from revision
`e28da7bd7421c810b8dafd75c74068ba208dd0e1`. Give a new assistant
context only the extracted documents and inputs, a Node.js standard
library environment and the task of writing a reader for
[INTEROP-004](../interop-004/README.md). Withhold project sources,
comparators, other conversations, expected answers and reviewer feedback
until the first program and its results are preserved. Record missing
or ambiguous requirements. The older BOOTSTRAP examples include outcomes
and are open to the implementer. This separation is by instruction.
One operator controls the exercise. There is no independent team.

Replay all 40 histories with the 232 ordered decisions. A simulated restart
must discard transient state and use a serialized committed record.
Require exact comparison of each returned code and checkpoint identity.
Record the first program and answer digests before comparison. Preserve a
failed attempt and describe changes before repeating the comparison.

Next use fresh synthetic deployments outside the delivered inputs. Exercise
all four slots, changed trusted inputs, time boundaries, changed bytes,
valid signatures on inconsistent state, incomplete handover and conflicting
certificates. Compare against both existing readers. Count a mismatch in
any decision or exposed identity as a failure. Verify that the reader
computes its result on changed inputs. Retain the input and answer digests,
tests and limits. Do not send any traffic or require a service account.

This is a documentation usability and interoperability test for the fixed
two-name profile. It adds no new protocol identifier or conformance score.
Network delivery, hardware recovery, production admission and the IPvX 1.0
acceptance exercise remain separate.

## Additional controls after the first comparison

The original program matched all 40 published histories and the first
88 supplemental histories. Inspecting the code raised a question about
the meaning of zero in a signed timestamp. Before amending any reader,
add eight histories to that same supplemental set. On slots 1 and 2
commission at Unix second one with names valid from second one. Compare
a properly signed initial timestamp of one with a properly signed zero.
Require rejection of the latter in line with both existing readers.
On slots 3 and 4 compare T equal to the largest uint64 minus 120 with
T one second later. Require rejection on overflow. Keep the results
from the original reader on both sets.

Independently check that observing another event after a conflict leaves
the saved clock fixed. Check that invalid hexadecimal text cannot advance
the clock, reserve a certificate or cause a signed conflict. Use separate
local controls for this transport encoding outside the well-formed files.
