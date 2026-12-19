# ROUTE-009 process replacement procedure

This local experiment tests whether fresh Go processes can restore their
registered identities and establish new sessions after the operating system
terminates the original routers. Keep the existing in-memory test as a
control. Use the same [five schedules](../route-008/profile8.py), the same
ingress omissions, the same Python replay and the [published normalized
histories](mixed-results.json). Do not change protocol messages, permissions,
timer values or route selection to fit the new process boundary.

## Conditions fixed before running

Use Python 3.13 with the pinned BCP dependencies, Go 1.26 and a POSIX host.
The current process test supports Linux and macOS.
No network access, production keys, wallets, live registry or real device
is needed. The test owns a fresh private directory per Go router. The
controller starts the Python queue and runs its own Go test binary for
each Go router, communicating over local pipes. There is one operator.
At most four Go routing children are live at once. Give each trial a
bounded wall time and stop the trial on any mismatch.

| Placement | Go processes at startup | Expected forced exits over five trials |
| --- | --- | ---: |
| go7 | 3, 7, 8, 19 | 3 |
| go13 | 3, 4, 8, 13 | 3 |
| pair | 3, 7, 8, 13 | 6 |

The remaining 38 devices, including both endpoints, share the Python queue.
The two original placements put opposite languages on each side of the
7–13 link. The paired placement also terminates both Go neighbours in
`cross`. Only one side stops in each of the other four schedules.

1. Generate fresh test keys in each initial child. Exchange public
   registrations only. Store exactly the local signing seed, local
   encryption key and 80-byte public checkpoint in a new private file
   before serving the first event. Trust the host and the test account.
   This temporary storage is specific to the process experiment.
2. At the existing queue halt at 13,600,000 microseconds, require the
   prior observed router state to be ready and idle. Send SIGKILL to
   the corresponding child without requesting a graceful shutdown.
   Wait for the operating system to confirm termination by SIGKILL.
   A timeout, any other exit or unexpected output fails the trial.
   Acknowledge the halt before the queue can schedule the next boot.
3. No event reaches the dead process. At 20,100,500 microseconds start a
   different process in its directory. Read the stored record exactly.
   Prohibit regeneration on a missing or invalid record. Check both public
   keys and compare the saved checkpoint to the fresh reconstruction from
   public registrations. Start with empty sessions, receive floors,
   attempts, packet queues and route state. Do not copy volatile state
   from the observer into the replacement.
4. Require the original HELLO, retry, return evidence and path behaviour.
   Each replacement must forward two DATA and two RECEIPT frames after
   recovery. Require six completed request and receipt exchanges per
   trial, including the middle round on the alternate path.
5. Check every router's final state, normal exit and cleanup. Across
   fifteen trials expect 60 initial processes, 12 confirmed kills, 12
   verified replacements, 60 clean final exits and 90 completed exchanges.
   Check the [prior transition counts](recovery-results.json) across
   generations and the exact normalized trace digest for each schedule.
   Retain public counts and the revision. Exclude private keys, paths,
   process identifiers and raw private logs from published results.

Only process death and restart are observed on the host. The queue clock,
port transfers and ingress omissions remain simulated. The 500 microseconds
between the model's halt and down events are a scheduling parameter. They
are not a measurement of termination latency. No claim follows about a
power failure, storage durability under device loss, real interface timing
or an independently authored implementation.
