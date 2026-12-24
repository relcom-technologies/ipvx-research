# STREAM-013 · Local choice before a two-path file opening

A sender can have several current advertisements and still lack a
usable pair. A route that permits a short opening may exclude file
blocks. The two replies also have different sizes. The source now
checks the entire pair against its local policy before sending the
first request. The receiving peer makes its own decision for each
reply.

The [plan](plan.md) was fixed at `8d7c520fd22d2a8ed1a6f12fdaf425211a12d535`.
The [source selection](choice.py), [fixture](fixture13.py) and first
two portable readers are at `aedf93504b4595cb2da00f88b70912e0a321f058`.
The input file section of the plan was added with the vectors. The
binary decision, cases to cover and local scope were unchanged.

## What the source can know

[ROUTE-001](../route-001/select_path.py) exposes every admitted first
edge as well as the original single minimum. For each advertised
suffix the source tests the same forward rules for both the opening
and bulk DATA. It checks whether the reverse policy permits at least
one suitable edge at each hop. This test has no access to the peer's
cache. Multiple announcements of one forward identity yield one
offer. The [pair decision](plan.md#portable-ranking-exercise) can skip
a cheap primary if it has no compatible backup.

[The in-memory exchange](fixture13.py) uses the same 42 public actors,
52 neighbour sessions, 12 routes per end and seven-hop paths as
[STREAM-006](../stream-006/README.md). Only the lab knows those
dimensions. The rankers take no fixture node numbers. The destination
uses its own sessions and advertisements for the exact reverse path.
On receipt both ends recheck their bindings before the fixture
publishes the accepted pair. Refresh rechecks the exact edges, versions
and sessions. A different permitted rule between the same two nodes
cannot take the place of the one used by the receipt.

## Reproducible checks

The [source tests](test_source.py) execute signed and encrypted BCP
opens with synthetic policy snapshots, fresh sessions and no sockets.
An accepted exchange has 292 setup frames and 28 opening frames.
Refreshing both paths adds 28 advertisements. No file data is sent.

| Changed input | Observed decision |
| --- | --- |
| Original policy in either direction | Select the least expensive route in each disjoint branch |
| Cheapest middle edge limited to 1,307 bytes | Move the first path to the next route in that branch |
| Limit raised to 1,308 bytes | Select the cheapest route again |
| First rule admits 144 bytes and a parallel rule admits 1,500 | Use the second rule for the same signed suffix |
| Only the costlier branch has a 185-byte reverse limit | Use it first for the shorter reply, then use the cheaper branch |
| Five configurations excluding all valid pairs | No opening frames |
| Peer lacks all return advertisements | Seven forward frames, no receipt or accepted pair |
| Source loses rights during the last reply | No accepted pair |
| Bound edge withdrawn during refresh | No renewal, even with a valid alternative |

These are unit and integration checks. The actors share one process,
one operator and a synthetic clock. No live registry, delivery of a
withdrawal to remote nodes, renewal of a worker grant, or physical
links are established here.

### Failed checks and corrections

The first parallel-rule test mistakenly copied the 144-byte limit
onto both edges. It correctly produced no pair. The test now builds
the second edge from the original full-size rule. A separate check
found that filtering every cached route could hide a conflict with
the saved checkpoint. ROUTE-001 now checks the journal on an empty
result after checking the clock. Missing ancestry and an older
checkpoint surface as distinct state errors.

Two later checks exposed gaps in this experiment's first refresh code.
After a read with no current routes, moving the clock backwards could
restore them. The fixture now tracks the last read even on an empty
result. A peer could also switch to a different return edge on the
same node sequence. The fixture now checks the original receipt path.
Both failures have regression tests. Other users of the underlying
BCP cache still need a monotonic clock.

## Portable exercise

Implement the [decision](plan.md) with the [inputs](cases.json) alone.
Keep the first output before opening the [comparison file](expected.json).
The [generator](vectors.py) encodes explicit decisions without consulting
a ranker. The [Python](rank.py) and [Go](rank.go) programs matched all
56 inputs. They selected 23 pairs, found no pair in five valid inputs
and rejected 28 malformed documents. Both also handled a maximum-size
document with indices 254 and 255, an extra byte and a count of 257.
This unscored exercise does not change the 675 INTEROP cases.

## Port for a device

An internal contributor received only the input descriptions and
cases, without a reader or comparison file. Its first C output
matched [the expected file](expected.json) byte for byte
(SHA-256 `582035abbe1891afd0fb76f563c636832a7d59badf6b52f29924ef91c74807dd`).
The first source used a 64-bit multiplication that needed a compiler
helper on ARMv6-M. The [included C99 port](rank.c) compares against the
eight bytes of the same limit instead. Its output was identical.
[Tests](test_device.py) check every hop-count limit, truncations, maximum
size, original indices and sentinel bytes around the output. This is
internal reproduction. No independent vendor took part.

Include [rank.h](rank.h). Call `ipvx_pair(input, length, output)` with a
stable, complete input and a separate writable five-byte buffer. The
return value is the number of bytes to consume. Zero means malformed
input and leaves output unchanged. One means no pair. Five contains
the selected pair. No allocation, sockets or registry access are
required. The caller retains the full input, up to 147,970 bytes.
Budget for the caller's buffers, admission state and interrupt stack
separately. A smaller board may need an explicit limit on the local
offer set. Never silently discard offers to fit memory.

These are object and static stack estimates from Clang 22.1.8 using
`-O2 -ffreestanding -fno-builtin -fstack-usage`. No undefined symbols
were listed by `llvm-nm -u` for these objects. The C tests ran on the
host. Cross-compilation does not demonstrate execution on the boards.

| Target | Text bytes from llvm-size | ipvx_pair stack bytes |
| --- | ---: | ---: |
| armv6m-none-eabi | 1,836 | 872 |
| armv7m-none-eabi | 1,892 | 848 |
| riscv32-none-elf | 1,070 | 832 |
| aarch64-none-elf | 1,628 | 848 |

Run from this directory with the [BCP dependencies](../../bcp/requirements.lock),
a C compiler, Go and an LLVM toolchain with the target backends.

```sh
export GOTOOLCHAIN=local GOPROXY=off GOWORK=off
go test -count=1 rank.go rank_test.go
go vet rank.go rank_test.go
python3 -B -m unittest discover -s . -v
out=$(mktemp -d)
for target in armv6m-none-eabi armv7m-none-eabi riscv32-none-elf aarch64-none-elf; do
  clang --target="$target" -std=c99 -O2 -Wall -Wextra -Werror -pedantic \
    -ffreestanding -fno-builtin -fstack-usage -include rank.h -c rank.c -o "$out/$target.o"
  llvm-size "$out/$target.o"
  llvm-nm -u "$out/$target.o"
  cat "$out/$target.su"
done
```

The Python fixture performs BCP admission. The Go and C ports only
implement the final local decision. The next integration step is to
carry these bindings into worker grants and a live file transfer.
