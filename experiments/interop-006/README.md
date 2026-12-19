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
