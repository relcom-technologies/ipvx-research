# INTEROP-008 · Verified file transfers over Linux virtual Ethernet

On 2026-12-19 the four trials passed on the first attempt.
The [procedure](linux-plan.md) was fixed at
`dde4644a81705131e10a164fbe9651f1953d15a7`. The actual run used
`6fe8a3f59d21412cef11f8ba27807fabafc1278c`. See the [complete replay
instructions](ethernet.md), [recorded link counters](ethernet/links.json)
and [file results](ethernet/results.json).

## Observations

| Source | Withheld after last edge | TX frames | TX bytes | Elapsed µs |
| --- | --- | ---: | ---: | ---: |
| Python | Eighth chunk | 322 | 403,067 | 1,229,107 |
| Python | Final ACK | 280 | 325,822 | 870,900 |
| Go | Eighth chunk | 322 | 403,067 | 968,933 |
| Go | Final ACK | 280 | 325,822 | 1,094,461 |

RX matched TX in every row. Each trial used 28 interfaces on 14 of
the 52 virtual links. All 76 other interfaces and loopback stayed idle.
All 420 rows of per-trial counters matched the captured traffic. The
kernel reported no drops. Both losses were applied by the supervisor
at the endpoint boundary. Each exchange reopened the received file
and compared it with the original. The earlier [pipe results](README.md)
had different labels and PCAP hashes. The counts, file hashes and
comparison lengths matched exactly. The unchanged Node.js replay
also verified all four Linux captures.

The supervisor took 5,296,570 µs including link setup and cleanup.
Each row includes socket setup, the worker and checks. The PCAP
timestamps remain logical time. These numbers cannot measure route
convergence or throughput on a physical link.

## Method and boundaries

The [supervisor](linux_driver.py) used a fresh container with no external
network, host mounts or production inputs. Only the supervisor needed the
two network capabilities. It checked the isolation conditions and the
[virtual links](../../route-003/fabric.py) before use. Each child received
28 prebound port sockets and 28 passive taps and dropped its capabilities
before starting the peers. Each received frame and its tap copy had to
match the transmitted bytes. The next relay or endpoint consumed the
received copy. The ingress digest of the sequence of two-byte big-endian
lengths and frames had to match the corresponding PCAP records before
the supervisor accepted each trial.

The two peers used pipes to the driver. Six C relay instances per
path ran in that driver. One team controlled every process. No physical
router failed. Grants, metadata and times remained local fixtures. The
test gives no evidence about live admission, an external operator,
arbitrary content in IXO2 or operation across multiple domains.

## Offline verification

From the repository root with the [BCP dependencies](../../../bcp/requirements.lock)
and Node.js 22, run the following. The check needs no network permissions.

```sh
p=experiments/interop-008/ports
python3 -I -B "$p/check_links.py" "$p/ethernet"
node "$p/replay.cjs" "$p/ethernet"
python3 -B -m unittest discover -s "$p" -v
```

## Repeating the optional lab

Use a disposable ARM64 Docker environment with the network capabilities
limited to the container as in [capture-linux.sh](capture-linux.sh).
Do not run the driver directly on the host. Go 1.26.4 built the Linux
peer. The lab used Python 3.12.16, cryptography 50.0.2 and OpenSSL 3.5.9.
The earlier images were absent. We rebuilt them from the two repository
recipes using the minimal sources below. Package repositories can change.
Record the actual image IDs and executable hashes for each reproduction.

| Artifact | Recorded SHA-256 |
| --- | --- |
| Local runtime image | `917ebc5b751e5ecce51cab036797b4cf1a3cd977e585952229d3838d7ba910b4` |
| Local compiler image | `76ef9d35b19ec00b967d0976ea4d8db4f313d0324e8ffb6df1b703f1104b76ec` |
| Linux peer | `d02759450855ad20c4759c1dd71caf9a9a1e54bdc50995c7f33100d21835da51` |
| Linux relay library | `de3e88b68fe016b6a92a9d65979490323dbfc31418ce49a571d1414d3e7e9784` |

```bash
set -euo pipefail
p=experiments/interop-008/ports
d=$(mktemp -d)
src=$d/src
mkdir -p "$src"/{experiments/wire-001,bcp,compiler}
cp experiments/stack-002/ethernet.Dockerfile "$src/Dockerfile"
cp experiments/interop-007/compiler.Dockerfile "$src/compiler/Dockerfile"
cp experiments/wire-001/{ipvx.c,ipvx.h,capture.c} "$src/experiments/wire-001/"
cp bcp/requirements.lock "$src/bcp/"
compiler=$(docker build --quiet --platform linux/arm64 "$src/compiler")
runtime=$(docker build --quiet --platform linux/arm64 "$src")
printf '%s\n' "$compiler" "$runtime"
bash "$p/build-linux.sh" "$compiler" "$d/run"
bash "$p/capture-linux.sh" "$runtime" "$d/run"
python3 -I -S -B "$p/unpack_linux.py" "$d/run/transfer.tar" "$d/verified"
python3 -I -B "$p/check_links.py" "$d/verified"
node "$p/replay.cjs" "$d/verified"
```

On failure keep the original archive. Only complete groups reach the
PCAP buffer. The extractor accepts only a complete seven-file result.
Record the failure before adapting or repeating the procedure.
