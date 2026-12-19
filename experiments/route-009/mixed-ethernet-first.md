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
