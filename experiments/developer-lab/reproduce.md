# IPvX Developer Preview 0.1

[Run the kit](README.md) · [Measured outcomes](results.json) · [Lab plan](../../docs/ipvx-1.0-developer-lab.md) · [Программа лаборатории](../../docs/ipvx-1.0-developer-lab-ru.md)

## Rebuild

At the repository root, with Python 3.13, run the following commands.

```sh
python3.13 -IB scripts/build_developer_kit.py
python3.13 -B -m unittest discover -s scripts -p 'test_developer_lab.py'
```

The first command recreates `data/downloads/ipvx-node-003-lab.zip` from the exact source files listed in [sources.json](sources.json). Read the [unpacking and setup instructions](README.md) before running. The SHA-256 digests detect changed bytes. Verify the digest against a trusted copy of the release. The inner `inventory.json` records the inputs used to prepare the original node. Some modules were extracted from larger research programs. The release includes the selected code, so reproduction uses only the public paths in `sources.json`. Changes to a shared module require retesting before updating any expected digest.

## What was measured

On 29 December 2026 UTC, two local series used fresh test profiles. Each had one NODE-002 baseline and eleven NODE-003 cases. The developer package runs the eleven current cases. The previous sender retried via R twice across the two baselines, even though S was available. With a single receipt deliberately withheld, NODE-003 chose S for the same first block after 5,039 and 5,024 ms and resumed R on the next block. With three withheld receipts, A stopped at 15,039 and 15,001 ms. A confirmed zero bytes and B stored 128. No fourth attempt occurred. When permission was withdrawn the sender stopped before another DATA packet. A policy refusal does not establish that the receiver had no earlier copy.

NODE-001 established the earlier suspended-relay control. In a separate NODE-002 recovery check using the current executable, two profiles each recovered 3,987 bytes after interruption. One in-flight DATA in each interrupted run had no paired reception, as expected. No completed transfer was replayed. The 265-byte retry trial and the recovery trial have separate counters.

The browser replays five first-block examples and the final totals. The local program checks recorded events, block identities, timing and file readback. A test-only copy drops receipts, while the application's source archive excludes the fault adapter. One operator controlled all four roles. The trial does not establish physical Ethernet delivery, external registry timing, independent interoperability, durability after loss of power or an installed desktop service. No personal keys or raw traces are included.
