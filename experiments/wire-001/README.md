# WIRE-001, portable BCP 0.2 decoder and capture reader

An experimental C99 entry point for operating systems, routers and devices.
The normative byte definitions remain in
[wire-format.json](../../docs/proposals/bcp-0.2/wire-format.json).
The code reads bytes without packed structs, host-endian casts, unaligned
integer loads, network calls or heap allocations. It accepts one untagged
Ethernet frame including the 14-byte header and excluding FCS.

**A successful parse does not authorize delivery.** A frame may be correctly
formed and still carry invalid signatures, a stale checkpoint, a replayed
sequence or a forbidden path. The decoder deliberately has no such state.
It performs no decryption. Keep the underlying frame alive and immutable
until all borrowed spans have been consumed.

## Integrating the C interface

Compile [ipvx.c](ipvx.c) and include [ipvx.h](ipvx.h). Only standard
integer and size types are required by the parser. Depending on compiler
and optimization, a freestanding runtime may need memory copy/clear helpers.
Provide the expected 32-byte deployment profile from local configuration.
Never discover the trusted profile from the incoming frame.

```c
#include "ipvx.h"

enum ipvx_status inspect(const uint8_t *ethernet, size_t length,
                         const uint8_t expected[32], struct ipvx_view *result)
{
    return ipvx_parse(ethernet, length, expected, result);
}
```

| Output | Meaning |
|---|---|
| kind | BCP type 1 through 7 |
| checkpoint | 80-byte reference to C, beginning with the 8-byte block number |
| session, sequence | Link session if present and sequence for ROUTE or packet frames |
| nodes, node_count | HELLO node, handshake pair, advertised suffix or full path, each NFT 32 bytes |
| hop | Current sender index for DATA, RECEIPT or ERROR |
| ciphertext, ciphertext_size | Ciphertext and tag only. Absent for control traffic |

For a successfully parsed HELLO, CHALLENGE or CONFIRM, call
`ipvx_initiator_nonce(&view)` to borrow the 32-byte initiator nonce from
the same input buffer. Other kinds return a null pointer. Copy the nonce
before reusing the frame. The [ROUTE-009 device test](../route-009/test_frames.c)
uses this accessor with the existing session field. The object sizes below
describe the original decoder before this accessor was added.

On error the decoder clears the output and returns a BCP structural error
number. Zero means parsed. No access to wallets, Relcom services, Python
or a proprietary SDK is needed to compile and run the C tools.

## Embedded builds

The following command builds the parser only, with an LLVM installation
that includes the respective targets. The PCAP file reader runs on the host.

```sh
for target in armv7m-none-eabi riscv32-none-elf aarch64-none-elf; do
  clang --target="$target" -std=c99 -O2 -Wall -Wextra -Werror -pedantic \
    -ffreestanding -fno-builtin -c experiments/wire-001/ipvx.c -o "$target.o"
  llvm-size "$target.o"
  llvm-nm -u "$target.o"
done
```

Local LLVM Clang 22.1.8 produced these relocatable objects on 2026-12-18.
Apple Clang 21 lacked the RISC-V target. All three builds below used the
same separate LLVM installation. The measurements exclude link-time
changes, runtime helpers, caller buffers and stack. They do not establish
hardware behavior.

| Target | llvm-size text bytes | Undefined symbols |
|---|---:|---|
| armv7m-none-eabi | 2276 | `__aeabi_memclr8` |
| riscv32-none-elf | 1238 | `memcpy`, `memset` |
| aarch64-none-elf | 1856 | none |

## Reading an existing capture

The optional [capture.c](capture.c) program uses standard C file I/O. Run
from the repository root. This example uses the **test profile** of the
published [NET-001-F](../bcp02-net-001-f/README.md) captures.

```sh
cc -std=c99 -O2 -Wall -Wextra -Werror -pedantic experiments/wire-001/ipvx.c experiments/wire-001/capture.c -o capture
profile=9d86b1973f3f71fcfd3c3fa5d535e13348af9cccbe3c25abfa3dc837b90cf595
./capture "$profile" experiments/bcp02-net-001-f/raw/run/captures/L1/capture.pcap
./capture "$profile" experiments/bcp02-net-001-f/raw/run/captures/L2/capture.pcap
```

The supported file format is classic little-endian microsecond PCAP 2.4,
Ethernet, zero zone and accuracy fields, snaplen 65535, original lengths
preserved, and records of 14–1514 bytes. Output is CSV with timestamp,
frame size, structural status, type, checkpoint number, path length,
hop index, link sequence and ciphertext length. Exit codes are 0 for
all parsed, 1 for at least one structural rejection and 2 for an unsupported,
empty, incomplete or unreadable file or invalid invocation. Treat output
as incomplete on exit 2. VLAN tags, PCAPNG and FCS are outside this tool.

## Cross-checks on 2026-12-18

```sh
python3 -B -m unittest discover -s experiments/wire-001 -v
```

C and Python agreed on the parsed fields or structural rejection for
the 50 original vectors, corrected N29 and all 429 historical Ethernet
frames. The 14 positive vectors produced 11,924 shorter prefixes, all
rejected. Tests also cover wrong profiles, reserved fields, length changes
and truncated capture records. An initial numbering error for status codes
3–5 was fixed against the wire table before rerunning these checks.

| Type | L1 | L2 |
|---|---:|---:|
| HELLO | 14 | 15 |
| CHALLENGE | 14 | 15 |
| CONFIRM | 14 | 15 |
| ROUTE | 84 | 86 |
| DATA | 28 | 23 |
| RECEIPT | 49 | 50 |
| ERROR | 11 | 11 |
| Total | 214 | 215 |

All 429 captured frames were structurally valid, including deliberately
rejected traffic. Nine of the 50 original vectors failed structural
parsing. Other negative vectors require later checks. This is a local
cross-language comparison, with no external-vendor result or rights grant.
See the [comparison kit](../interop-001/README.md) for whole-core decisions.
