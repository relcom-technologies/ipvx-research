# STREAM-007 · File recovery after an IXO3 opening over Ethernet

Both directions completed a 1,000,000,000-byte file after the same
mid-batch failure. A Go sender and a Python sender each selected the
alternate path on their own clock. Each receiver checked the complete
file against the digest delivered in the opening. The six cases in
the [plan](plan.md) passed their first attempt on 2026-12-19.

## From the opening to the file

The [control adapter](native.py) transported the two [IXO3 requests](../stream-006/opening.md)
and their distinct receipts over the two routes in the Linux lab.
The adapter accepted the ordered pair before configuring the workers.
Each initial exchange used 320 BCP frames, including 28 on the selected
paths. Each grant added 14 route announcements. The four ciphertext
lengths were 144, 154, 144 and 186 bytes in exchange order.

The Go endpoint at node 1 and the Python endpoint at node 2 used
the authenticated length, digest, contexts and keys. Only the sender
received the [public generator seed](objects.py). It hashed the object
before declaring readiness. The receiver had no expected byte pattern.
The twelve bulk relays received link material, lengths and contexts.
They received no seed, file digest or endpoint keys. This configuration
separation does not make the public fixtures confidential.

The driver stopped just the node 7 bulk process with SIGKILL while it
held the eighth DATA chunk (`prefix7`) or the final ACK (`final`).
Carrier stayed up. The receiver compared the retained 8,960 bytes or
last byte before acknowledging on the alternate. The sender checked the
final digest. The driver reopened and hashed the full file after the
workers exited. The supervisor verified its length and removed the links.

## Measurements

Times in microseconds use the sender's monotonic clock. Recovery runs
from the first attempt at the interrupted batch to acceptance of the
alternate ACK. It includes the intended timeout. Retry measures just
the part after starting the alternate attempt. Transfer covers the
sender's active interval. The supervisor interval includes lab setup,
opening, source hashing and teardown. Each case name links to the raw
files. Source **a** is Go and source **b** is Python.

| Case | Transfer | Recovery | Retry | Supervisor | BCP frames | Grants |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [a-40961-prefix7](evidence/a-40961-prefix7/) | 1,009,849 | 1,005,723 | 3,403 | 7,949,677 | 348 | 2 |
| [b-40961-prefix7](evidence/b-40961-prefix7/) | 1,005,214 | 1,002,845 | 1,116 | 7,822,285 | 348 | 2 |
| [a-40961-final](evidence/a-40961-final/) | 5,014,674 | 5,012,406 | 2,124 | 11,703,177 | 390 | 5 |
| [b-40961-final](evidence/b-40961-final/) | 5,008,494 | 5,006,384 | 2,701 | 11,919,880 | 390 | 5 |
| [a-1000000000-prefix7](evidence/a-1000000000-prefix7/) | 40,680,299 | 1,005,280 | 2,837 | 49,801,855 | 880 | 40 |
| [b-1000000000-prefix7](evidence/b-1000000000-prefix7/) | 38,450,808 | 1,004,191 | 1,591 | 46,786,016 | 866 | 39 |

All six IXB2 frame and octet totals matched the precomputed table.
Across all runs the totals were 12,305,993 bulk frames, 15,699,644,324
bulk Ethernet bytes and 3,222 control frames. Each directed hop
contributes separately. Neither counter on any of the 104 interfaces
per case reported a drop. Both short final retries succeeded after
primary grant expiry. No primary grant started after the process died.
For the large transfers the alternate received 14 and 13 further grants
respectively after that event. A grant record documents authorization
issued at the driver. It does not time each worker's local application.

All 476 recorded bulk arrivals after termination used the alternate.
Each of the 1,715 retained arrivals fell inside a grant whose control
checks had already finished. The smallest remaining interval was
2,953,535 µs. During the large Python-to-Go retry, a renewal was still
in progress when the replacement ACK arrived. The preceding grant
covered that retry. The renewal finished 6,251 µs after recovery.

Both large runs confirmed 97,657 batches each. At offset 499,998,720
the receiver retained bytes through 500,007,679. Both reopened files
matched SHA-256
`1fac17736574dd7a60b301a3465ccd987f399b62c24f700dfa6a3ad38028fc0f`.
All short bulk frames and 262 and 263 large bulk frames respectively
were retained. Together the 1,715 samples cover all short objects and
33,280 distinct application bytes of each large object. All control
frames are present. Link hashes, counters and file checks cover the
remaining traffic in aggregate. The samples cannot reconstruct every
intervening frame.

## Offline verification

For an input-only exercise see [the vendor replay](replay.md).
The [exporter](portable.py) verifies the six trials before extracting
the [timings and raw frames](evidence/inputs.json). Rebuild this file
from the repository root with
`python3 -I -B experiments/stream-007/portable.py` and compare stdout
byte for byte. The [kit](../interop-001/README.md) includes the six
control captures and this index. It omits the worker reports and
the reference implementation.

In [two internal trials](trial/README.md), separate agents used only
the implementer ZIP. One reconstructed the short files and the other
checked coverage from timing and frame headers. Both first answers
matched the recorded ranges and recovery times for all six transfers.
Both agents belong to this project team.

Use Python 3.13 with [the pinned dependencies](../../bcp/requirements.lock).
From the repository root run the following without any network privileges.

```sh
python3 -B -m unittest discover -s experiments/stream-007 -v
python3 -I -B experiments/stream-007/audit7.py experiments/stream-007/evidence/a-1000000000-prefix7 1 1000000000 prefix7
```

[Replay](audit7.py) checks the selected profile, signed control exchange,
grants, retained file bytes and frames, recovery, both ends of each
directed link and the kernel totals. [Negative controls](test_evidence.py)
include altered file and endpoint digests even with recomputed report
hashes, a changed counter and attempts to mix IXO2 and IXO3 evidence.
The [control tests](test_native.py) use memory and exercise rejection
before release of a grant. CI uses offline tests only.

## Repeating the lab run

The plan was fixed at `91e52f4e4d77247d99f44f52e6ae3a8eda6d2def`.
The [preflight clarification](plan.md#preflight-clarification) and all
trials used `700e12fa9dd105e027ba4f0b1cbe35bbeb31812a`.
Go 1.26.4 built the Linux ARM64 worker. The container used Python 3.12.16
and cryptography 50.0.2. The recorded SHA-256 values are below.

| Item | SHA-256 |
| --- | --- |
| Local STACK-002 image ID | `cbfcd023e5adfeebd4430645b7dbd98a04f4a427529c1322c23d7fb82125651f` |
| Worker | `8d1fee7017511dc85e04e82ca8b4a7917cd7e9838071669f9e2015efb612d480` |
| Python endpoint | `1fe2fee6e1c22e1e5562b1c9b1e31794652834beacab5bef4692a4e8b45721bb` |

For a new measurement, use a dedicated Linux ARM64 Docker environment.
Review the [isolation and limits](plan.md#setup-and-controls) and
[capture script](../stream-002/capture.sh) first. Use the local immutable
`IMAGE` ID of a reviewed [STACK-002 build](../stack-002/ethernet.Dockerfile).
Each case needs NET_ADMIN and NET_RAW only inside its own disposable
network namespace. The driver drops capabilities before processing
protocol traffic. No host paths or external network are attached.
Stop on the first failure and retain the output, including partial files.

```sh
set -eu
out=$(mktemp -d)
lab=experiments/stream-002
(cd "$lab" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -o "$out/worker" .)
for row in "40961 prefix7" "40961 final" "1000000000 prefix7"; do
  size=${row% *}
  mode=${row#* }
  for source in 1 2; do
    label=a
    if test "$source" = 2; then label=b; fi
    case_dir="$out/$label-$size-$mode"
    bash "$lab/capture.sh" "$IMAGE" "$out" "$source" "$size" "$mode" --ixo3
    python3 -I -S -B "$lab/unpack.py" "$case_dir-ixo3.tar" "$case_dir"
    python3 -I -B experiments/stream-007/audit7.py "$case_dir" "$source" "$size" "$mode"
  done
done
```

## Limits

One operator controlled all 42 BCP identities, selected the paths and
issued the grants. Both bulk implementations belong to the same team.
Timings, grant counts, fresh keys and packet bytes can vary. This test
does not establish real registry withdrawal, independent routing domains,
physical link performance or interoperability with a manufacturer's
implementation. Relay loss leaves the alternate authorized. Withdrawing
permission during a live IXO3 transfer remains a separate experiment.
