# NET-001-L · Reader process interface for interoperability tests

Use the [signed state exercise](../../data/reader-exercise/publication-exercise.md) for bytes,
selection, signature verification, clock, history and path rules. The
following extension supplies records through a nonblocking, read-only FIFO
descriptor. A second read-only descriptor refers to an unlinked regular
file. Only the publisher owns write access. The controller starts the candidate as
`READER --pipe FIFO_FD MARKER_FD`. The two decimal descriptor numbers
are its only additional handles. They designate the FIFO read end first
and the read-only marker second. The FIFO descriptor must fit in the
platform's select set. The Python comparison fixture receives the same
two numbers as positional arguments. The controller sends exactly one S
or T setup line, then expects `ready` and LF. Flush each complete reply
immediately. A new run requires a new process. EOF on the control
channel ends the run.

For each query the controller sends one LF-terminated ASCII line.

```text
Q tick0 wall0 tick1 wall1 C saved pause
```

All clock values use integer nanoseconds. The first pair applies to
decoding, the second to use. The caller's UTC is floor(wall0 / 1 second)
and must be within five seconds of the local UTC at both samples. C and
saved are either a dash or a full 80-byte checkpoint in lowercase hex.
C defaults to the latest. A dash for saved means no journal constraint.
The pause flag is 0 for normal operation. With 1, immediately before
the second marker read, output `drained` with LF and wait for one line
`resume`. This barrier is used only when a second read is expected.
It is a test control, never a request to the state reader for new data.

Reply on one line terminated by LF.

```text
state sequence decoded forward reverse
```

Use the earlier output rules. The added decoded field is the decimal
height of the most recently accepted record or a dash. Sequence and
height report decoding progress even when a view cannot be used. They
are not approval or a persistent journal entry.

## Ordering

1. Read the marker using an offset-zero read of up to 41 bytes.
   Empty means pending. Otherwise require exactly 40 bytes, the pinned
   key and a positive sequence no smaller than the accepted sequence.
   A bad length or key closes access with STATE_UNAVAILABLE. Zero or
   regression gives STATE_CONFLICT. Apply the first clock sample.
2. If pending, consume nothing and go directly to step 4, skipping the
   barrier and the second marker read. Otherwise accept only the prefix
   through the sampled sequence. A gap above eight records closes access
   before consuming any bytes. Each read must yield
   one complete signed record without waiting. A short read, an absent
   record, a closed pipe or an overrun gives STATE_UNAVAILABLE. Apply the
   existing verification and history rules to each record in order.
   A newly queued record beyond that prefix belongs to a later request.
3. Without consuming another byte check for pending bytes or EOF. Recheck
   the marker. If it changed or became empty, report temporary
   STATE_UNAVAILABLE and preserve the decoded prefix. If unchanged,
   pending bytes or EOF make the port permanently unavailable.
4. Sample the clocks again even when the marker was empty. Honor the
   high-water UTC offset, latest age, six-second limit since probe start,
   requested checkpoint history, then saved history. Missing C gives
   FINALITY_REQUIRED. Missing saved gives STATE_UNAVAILABLE. Check C
   and latest against both caller and current UTC and the clock fence.
   Only then report either path. A changed marker, a missing history
   lookup or a lease that lapses during use does not poison the port.
5. Descriptor, admission and clock failures close the instance. A terminal
   STATE_UNAVAILABLE may later yield STATE_STALE once the retained latest
   header expires. An unavailable mandatory read in this test leaves the
   marker empty and closes the source. It never commits a status record.

Only successful records under the three-receiver marker scheme are
considered. Live clocks, trust provisioning, network transport, state
proofs, forwarding, journal persistence, setup replacement and deployment
are outside this test interface.
