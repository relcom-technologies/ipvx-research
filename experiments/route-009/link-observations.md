# Two-port session observations

## Measurement boundary

The [procedure](link-method.md) and [input contract](link-exercise.md)
were fixed at `52438346890e65b24f3b6c50694eec8217a80fab`. The [results](link-results.json)
identify the original captures and the exact implementation revision.
The same operator ran all implementations on 2026-12-19.

The exporter authenticated the retained histories with the previous
readers, then projected the ordered inputs at each transit position.
The Python reconstruction checks each committed send, recorded disposition
and final session against those histories. The signed reports contain
actions. The full post-event snapshots are derived expectations.
The C and Go controllers see the complete frames and local event types.
The comparison covers decisions, discovery, readiness, owed output,
pending and installed state and sequence counters after every event.

| Recorded action | Count |
| --- | ---: |
| Initial boots | 82 |
| Recovery boots | 54 |
| Incoming frames presented | 1,984 |
| Outgoing transmissions committed | 1,869 |
| Total | 3,989 |

| Decision on those actions | Count |
| --- | ---: |
| Ordinary success including boots | 3,767 |
| Superseded reply | 36 |
| Session mismatch | 26 |
| Held route | 53 |
| Crossed HELLO suppressed | 13 |
| Short return consumed | 94 |

The 82 device histories contain 323 local session installations.
A single ordinary route also cleared provisional status. In all 41
trials the final session on 7–13 matched at both ends, including the
paired send and receive counters. The exporter checked two DATA and
two RECEIPT sends after the interruption per trial, 164 in total.
Counts describe the retained runs only. The exercise adds no traffic.

No upstream denial was logged on these two positions in the projected
inputs. Five extra controls on copies add 51 rows including the reset
prefixes. Two refuse an otherwise matching reply before admission,
one attempts to commit a required send on the other port and two
repeat a counted event. Every final control left both ports unchanged.
The [C unit tests](test_links.c) also cover replacement on one port
while preserving the other, reset during a pending send, bad profile,
truncated input and the last representable sequence.

## Additional specification-only implementation

After the first measurements a fresh project assistant received the
task files with no previous conversation, project source or expected
answers. The instruction restricted it to these inputs and a separate
working directory. This was procedural separation on the same host.
It wrote [a Rust adapter](link_answer.rs) with the standard library.
The first source at `893b53f356119477077d8719dd3f30efed7dc796` produced
all 4,040 matching rows on the first attempt with Rust 1.96.1 on
macOS ARM64. The author treated a mismatching outgoing CONFIRM nonce
as a failed obligation, and an incoming CONFIRM with an unexpected
session ID as superseded. The task does not test all possible frames.

The first adapter trusted the task's initial reset and length limit.
The follow-up uses a fixed frame buffer and enforces the same task
framing as the host C adapter. Six local input checks covered an
empty stream of events, a missing reset, invalid mask, nonempty
reset, oversize frame and partial header. The revised version produced
the identical answer on the original task. Both source digests and
the common answer digest are retained. External authorship is open.

## Resources and comparison

Native C99 and Go matched the Python reconstruction on all 4,040 rows
on their first comparisons. A rebuild of the earlier Linux ARM64 Go
worker with the original flags produced its original digest. The new
test adapter is excluded from that worker.

| Emulated target | Controller bytes | Executable bytes | Read-only bytes | Matching rows |
| --- | ---: | ---: | ---: | ---: |
| ARMv7-M | 248 | 7,164 | 16 | 4,040 |
| RV32 | 248 | 4,072 | 0 | 4,040 |
| AArch64 | 248 | 5,356 | 80 | 4,040 |

The controller size includes the 32-byte profile and ABI padding.
To measure it compile a declaration of
`unsigned char controller[sizeof(struct ipvx_links)];` with
`#include "link.h"`, `clang --target=TARGET -std=c99 -ffreestanding -c`
and read the symbol size with `llvm-nm -S -t d`. Executable sizes
include the linked decoder, slot operations, answer serialization and
retained compiler helpers. The harness counted all allocated read-only
sections including unwind metadata. No linked mutable sections remained.
The emulator reserved 512 bytes for state and 16 KiB for stack.
Neither reservation measures peak use. Frame buffers, driver, runtime
and upstream verification have additional costs.

During setup a direct Python import lacked the experiment search path.
The exporter loads the existing reader first. The default compiler
lacked the required RV32 target. The build used the same cross-capable
Clang on all three targets. Sandbox DNS prevented the first dependency
download. The isolated emulator smoke test stopped with SIGILL during
memory mapping in the sandbox. The same setup outside the sandbox
completed its smoke test. These were setup failures before comparing
device answers. All three full emulations completed outside that
sandbox, each using only the project's sources and the local task.

This is a deterministic check of a bounded component on earlier
laboratory observations. Signature validation, caller authorization,
freshness, physical packet transmission and performance on actual
devices remain separate tests. Agreement does not demonstrate external
authorship, global convergence or adoption of a standard.
