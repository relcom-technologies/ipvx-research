# ROUTE-009 initial observations

## First incomplete capture and revised hypothesis

The first go7/single-challenge-pending trial completed. The next
go7/single-challenge-installed trial exited unsuccessfully. Multiple
Python children reported the router event bound, the supervisor saw
wrapper 14 stop early and the output writer reported no space left.
The retained prefix is 127,488 bytes with SHA-256
`cf19e3f9e93f04b711ea44afe176317239aae686fa5f8cf3e9763b425211acec`.
It is a truncated outer tar. No complete observation, timing, protocol
failure or session outcome is inferred from this file. The cause of
the bound violations and their relationship to storage are unknown.

Hypothesis for the repeat: transient local resource pressure may have
interfered with completion. Free space in the disposable compiler cache,
preserve the incomplete prefix outside accepted inputs and retry this
case with the same executable, container, timers, limits and verification.
Record the available space before each subsequent capture. Keep all
successful samples including the first. Stop again on any failure.

A separate first instrumentation check on the earlier Python recording
of cross-confirm-installed invoked the older capture reader without the
mode-specific route selector. It reported a choice mismatch. Passing
the ROUTE-008 selector as in audit9 restored both placement projections
on the same file. The acceptance conditions were unchanged.

## Review of the incomplete input

A rejection control on the incomplete prefix failed its expected error
type. Python tarfile reported a short member while reading its body.
The reader had already refused the input. Check the advertised member
extent against available bytes first so the same failure reports a
bounded envelope error before any extraction. The raw prefix stays
unchanged.

## Restoring the local lab

The first retry stopped at Docker image inspection. No new container
or observation was produced. Docker reported a stopped engine and two
storage errors. Normal restart timed out. With the owner's permission,
a forced stop followed by a normal start restored the engine. The same
image ID was available and the host reported 5.2 GiB free before resuming.
Repeat the outstanding schedules under the original limits and check
that the previously successful sample still verifies. No change in
system settings, test clocks, router code or admission rules is needed.

## Outcome after recovery

The previously incomplete go7/single-challenge-installed case completed
on repeat with 1,088 frames, six exchanges and a 3,201,581 us hold.
All 24 complete trials including the earlier go7/single-challenge-pending
sample passed the Python review. The extra Go check first replayed the
twelve go7 cases using a temporary test selection. The unmodified full
reader then verified all 24 inner recordings. Neither reader counted
the incomplete prefix as a trial. The local kit comparison initially
stopped when a shell loop reused zsh's path variable. Rerunning the
file comparison with a different variable matched all 25 fixture inputs.
