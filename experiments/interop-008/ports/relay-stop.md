# INTEROP-008 · One live forwarding process stops

On 2026-12-19, all four local transfers completed over the alternate
path after the driver stopped the C relay process at node 7. Both
40,961-byte files matched after reopening. The Linux receive and
transmit counters each matched all 1,190 frames and 1,446,662 bytes.
The [input record](outage/results.json) binds each interruption to
one frame. See the [link counters](outage/links.json) and
[offline exercise](outage.md) for all four captures.

## What failed and what recovered

A [separate child](outage_relay.py) ran the unchanged C library for
node 7. It received its two neighbours' link material for each direction
and no endpoint keys in its configuration. It inherited no network
sockets. Eleven other C relay instances ran in the unprivileged driver.
The isolated Linux lab and socket adapters were the same as in the
[earlier experiment](linux.md). Both endpoints used the same binaries
or sources, the same source files and fresh public fixture labels.

Each ordinary frame required the child to validate the input, calculate
the next frame, check its grant and return the two frame hashes.
The parent checked both values before allowing release. On one preselected
input the parent instead terminated that child. It required the expected
prior counts, signal 9 exit status, EOF and no outgoing frame. An
unexpected error or exit failed the trial. No relay was restarted.

| Sender | Trigger | Last input at node 7 | Earlier forwards by this child | Remaining frames on this primary path | Total captured |
| --- | --- | --- | ---: | ---: | ---: |
| Python | DATA at 29,440 | 13 → 7 | 25 | 0 | 319 |
| Python | ACK at 40,961 | 4 → 7 | 37 | 0 | 276 |
| Go | DATA at 29,440 | 4 → 7 | 25 | 0 | 318 |
| Go | ACK at 40,961 | 13 → 7 | 37 | 0 | 277 |

In the DATA cases the receiver had already stored 29,440 bytes.
On retry it compared the last 8,960 of those bytes before accepting the
missing chunk. In the ACK cases it compared the final byte before
reissuing the digest ACK. All four senders accepted five ACKs each.
A second run in the earlier boundary-loss mode with the updated
driver again produced 1,204 frames and 1,457,778 bytes. The two
experiments have separate validation rules.

## Provenance and reproduction

The [procedure](outage-plan.md) was fixed at
`8be3aa772204f951b16a44011708f3941780e126`. Code revision
`e465ad5a910efda7c82bbdd51a1afda3697ac87b` encountered a missing
local runtime image during preflight. No container started. We rebuilt
the image with the same recipe and recorded that preparation issue
before running revision `8e2ce0f3ebc6676447c77de81ad66e739489bbc3`.
All four transfers passed on the first actual run. The new image ID
was `sha256:a69b2be77f7fad029d3d8d0f6987ca896fadd7d26d88c78807f539cb0ad9c460`.
The hashes of the ARM64 peer and C library matched the previous run.

Inspect the public data offline from the repository root with the BCP
Python dependencies. No Docker capabilities are needed for validation.

```sh
p=experiments/interop-008/ports
python3 -I -B "$p/check_outage.py" "$p/outage"
python3 -B -m unittest discover -s "$p" -v
```

To repeat the isolated Linux lab, use the [image preparation](linux.md)
and stop after building the peer and library in a fresh directory.
Then run these commands instead of the boundary-loss capture.

```sh
bash "$p/capture-linux.sh" "$runtime" "$d/run" outage
python3 -I -S -B "$p/unpack_linux.py" "$d/run/transfer.tar" "$d/verified"
python3 -I -B "$p/check_outage.py" "$d/verified"
```

The measured 5,273,968 µs covers the entire supervised series including
setup and cleanup. The sender still receives a simulated timeout from
the driver. Frames prove where forwarding ceased. The signal and
storage reports come from the supervisor. This single-container trial
leaves autonomous failure detection, physical devices, larger transfers
with real interruptions and independently operated networks open.
