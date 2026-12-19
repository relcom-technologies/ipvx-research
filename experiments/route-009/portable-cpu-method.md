# Freestanding C and Zig on three emulated CPUs

## Procedure before compiling the ELF targets

Use the [in-module provider](portable-method.md) from
`d84c35cb2c107666821ea03318d9c9c42af3072e` and the same public task.
Keep both recorded outputs of the WebAssembly runs. The SHA-256 of
the original module is
`2382e23ac84d0e99fd24c777d76be98d14c045ed86bf284f19c40187506763ec`.

Build for ARMv7-M, RV32 and AArch64. Use freestanding images with an
explicit link layout and the same public entry points as the module.
Call only the built image. No host functions, cryptographic hooks,
network, storage, timer or OS primitives in the target. Set up the
emulated CPU, stack, registers and request buffers on the host. Require
the normal return address and stack after every call. Serialize all
access and reset the observer between the two histories of each section.
Use only reviewed project builds in the emulator. Never load a third
party executable with the harness.

First compare the complete first section (both local histories) on
each target. Compare all its rows with the corresponding prefix from
the original reviewer, including the exercise identifier. Do not select
which events to include by their outcome. Then process all 41 sections
on each target with the same code. Keep sizes, counts and results of
the first section distinct from complete runs. Preserve partial progress
if an execution limit intervenes. Require 3,989 original rows, 10,113
successful signature verifications and 3,345 frame hashes for a complete
pass. Include the memory used by cryptographic operations and report
loaded sections separately from the observed stack write span. Use
a stack reserve of 128 KiB. No performance inference from emulator
wall time. A measured write span is not a guaranteed bound.

Do not change any original frame or expected decision. Exercise paired
refusals separately in WebAssembly. Retain the first failed comparison
or build stop, its scope and a revised prediction before repeating it.
Physical processors, startup firmware, live registration and independent
operation remain open.
