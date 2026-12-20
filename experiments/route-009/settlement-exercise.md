# IPvX ROUTE-009 · Reporting two requests on one client

Implement this experimental local interface using only these instructions
and events.txt. No connection or project code is needed. Use a language
of your choice. Keep the first answer, source revision, target, tool
versions, assumptions and any first error before comparison. Return data
only. These are valid inputs on a trusted monotonic clock.

## Events

Each case starts with two empty records and one free transmission slot.
The client has one fixed source and one fixed destination per case.
The first START names X and the second START names Y. Each is a separate
application instruction. Their 32-byte message identifiers differ even
though their payloads are identical. Each non-timer event identifies a
request by its own identifier. A receipt can concern an older request.

Each line has four single-space-separated ASCII fields with LF termination.

```text
case microseconds operation identifier
```

Case numbers start at 1 and increase by one on reset. Times are unsigned
decimal offsets from the first START in that case, in nondecreasing order.
Process equal times in file order. Identifiers are 64 lowercase hexadecimal
digits, or a single hyphen on TICK. Receipt events have already passed
the normal receiver checks including current permissions, source,
destination, identifier and request hash. Unavailable replies generate
no receipt event. Do not infer the remote result from elapsed time.

## State after each event

Before processing **every** event, if the active request is more than
2,000,000 microseconds past its START, change WAIT to UNKNOWN and release
the slot. The exact deadline still counts as on time. No other record
expires in this exercise.

* START takes a free slot and changes the new record from EMPTY to WAIT.
* RETRY reuses the active request and leaves its original deadline intact.
* TICK only advances time.
* ACCEPTED or COMPLETED releases the slot only if it holds this identifier.
  Record the timing of the first receipt of either kind once. ACCEPTED
  establishes acceptance. COMPLETED establishes completion, even if it
  arrives first. Record the timing of the first COMPLETED once. COMPLETED
  survives later ACCEPTED and repeated COMPLETED for the same result.
  An UNKNOWN record can receive either kind. Do not create a request in
  response to silence.

For each timing use "-" before observing it, "ok" at or before that
request's deadline, and "late" afterwards. The two timings are independent.
A late completion following timely acceptance keeps the first timing.

## Output

Write one ASCII line per input line, in order, single spaces and LF, no
header or commentary. Use the same decimal case and time as the input.

```text
case microseconds active X_state X_first X_completion Y_state Y_first Y_completion
```

Use X, Y or - for the active slot. States are EMPTY, WAIT, UNKNOWN,
ACCEPTED and COMPLETED. All timings initially equal "-". Record the
state immediately after each event, including repeated times. The
exercise covers two retained records and one transmitter in memory.
It assumes a single ordered source of events and no restart. It tests
the client report only. Packet validation, end-to-end execution, route
choice, retries initiated by the application and durable recovery are
outside this interface.
