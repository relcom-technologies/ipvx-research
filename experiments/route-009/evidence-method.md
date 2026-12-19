# Freestanding C verification of signed local events

## Procedure before comparison

Use the [signed exercise](checked-exercise.md) and [results](checked-results.json)
from `3c786236469d769bc5c531ba00a07628ce250907`. Do not change any original
observation, expected answer or device rule. The earlier C controller
expected an authenticated event. Add a portable observer before that
controller. Require the complete public checks in the signed task.
This is a way to test an implementation boundary, not a new wire format.

Prepare inputs with a standard-library host adapter that authenticates
the task identifier against the pinned digest, verifies the fixed profile
and policy assumptions and reconstructs the registry checkpoint from
the public roster. A device has to trust that provisioning step.
Pass it only the policy, profile, checkpoint, public signing keys and the
events of the current local history. No answers, reference reader or
private keys may enter this adapter. Allow no external service calls.

Use C99 without heap allocation in the observer. It owns the decoded
evidence that survives an event. Limit each port to 16 HELLO and 16
CHALLENGE records per history. Reject exhaustion without eviction.
These are test limits chosen to bound a replay, not proposed live
router limits. Keep the public evidence separate from volatile device
state. It may establish the origin of previously signed traffic across
a reboot. It must never authorize session installation. Enforce the
inclusive local five-second deadline for each handshake reply, the
absolute expiry and the traffic windows. Account for all registered
peers, roles, directed policy, signed fields and route suffixes.

Use the same C sources with two platform adapters. On the host use
OpenSSL libcrypto for SHA-256 and pure Ed25519 verification. On emulated
ARMv7-M, RV32 and AArch64 let the C code construct and pass every
verification input to a host provider using Python cryptography and
hashlib. Return only the result or digest. Do not count provider cost as
emulated device cost. Compare each complete output byte for byte with
the original reviewed answer, including every refusal. Require 3,989
rows, 3,853 frame events and 10,113 successful signature verifications.
Report the observer size including device state, the read-only policy
and registry sizes, linked code and measured stack activity separately.
Run the old emulation again to check the shared build harness.

Use separate local controls on copies for a wrong signature, port, key,
checkpoint, table capacity and the exact deadline versus one microsecond
later. Refusing public evidence must preserve the observer and output
buffer. A valid obsolete frame still produces a device decision.
Run native C unit checks, compiler diagnostics and the project tests.
Preserve any failed comparison and record a revised hypothesis before
repeating it.

Physical timing, an implementation of the crypto provider on a board,
live registration, rate budgets, new traffic and independence remain
outside this test. All work is under one operator.
