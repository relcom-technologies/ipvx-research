# ROUTE-005 · Autonomous discovery, aging and recovery

## Procedure before trials

Can separate routers establish sessions, propagate signed advertisements,
choose a path, age it out and recover without a controller telling them
which peer or route to use during operation? Exercise the existing
[BCP 0.2](../../docs/proposals/bcp-0.2/README.md) control and packet
formats on the [42-node topology](../route-003/README.md). Leave the
loopback configuration unchanged. Docker may keep that interface up.
Require zero loopback traffic by counter differences. No live registry, credentials,
wallets, host mounts or external network. This tests autonomous BCP
delivery. The separate bulk stream profile still depends on local
provisioning. No new wire format or standards decision follows.

Use a separate disposable read-only Linux ARM64 container for each
case. Allow 4 CPUs, 2560 MiB memory, 192 tasks, 96 MiB temporary storage
and 90 seconds. Open 52 private Ethernet pairs without IP addresses or
routes. Keep every link up. Before traffic, start 42 separate workers,
each with only its own prebound sockets. Workers drop capabilities
before generating fresh Ed25519 and X25519 keys. The parent collects
only public keys, assigns them to the synthetic identities and distributes
a common public roster and monotonic clock origin once. Each worker
checks its own entry. Only the selected omission workers receive a
local fault flag. Close startup pipes before time zero. No subsequent
instructions, packet selection, link changes or side-channel grants.
Record all traffic with passive taps. Check interface counters, zero
drops, worker exit, carrier and link removal.

The roster is trusted test provisioning. All processes, network
interfaces and clocks belong to the same operator and Linux kernel.
Process separation does not isolate a worker from a privileged host.
The test trusts its supervisor, worker code, clock and synthetic
registry. It cannot establish independent sites, bootstrap without
an initial configuration, externally verified finality or protection
against a malicious administrator.

### Local decisions and limits

Use the [public parameters](profile5.py). In each of `full`, `primary`,
`both`, in that order, start fresh. Never reuse an earlier key.
No node gets an endpoint private key other than its own. Use a single
packet checkpoint derived from this run's public roster, unchanged
throughout the trial. Preserve the ROUTE-003 roles, edge costs and
connections. One time base for measurement, with synthetic UTC second
2,000,000,000 at the origin. Times below are seconds since that origin.

1. For each adjacent pair let the left node send HELLO at 0.1 plus
   1.4 times its zero-based rank among the right node's incoming
   neighbours in link order. This spaces the three possible groups
   under the one-HELLO-per-second limit. Each worker responds locally
   with CHALLENGE or CONFIRM. Require all 52 sessions by 3.9 seconds,
   with expiry at synthetic second 2,000,000,200.
2. At 4.00, 7.65 and 11.25 each endpoint originates a new advertisement
   per port. Each router exports a verified signed suffix only toward
   the opposite endpoint, adding its own edge and signature. Keep
   the advertised lifetime at 30 seconds. The five-second **local**
   route-cache age still applies. Finish each wave within one second.
   Wave one and wave three must propagate all 136 advertisements.
3. Only on wave two, in `primary` node 3 withholds all its exports.
   In `both` nodes 3 and 23 withhold theirs. In `full` all workers
   continue. The affected worker authenticates and records each input
   before suppressing the individual exports. It continues to process
   packets. Require respectively 136, 97 and 58 advertisements during
   the second wave and 0, 9 and 18 explicit omissions. No suppression
   of DATA or receipts is scheduled.
4. Both endpoints independently attempt a distinct 208-byte DATA at
   5.45, 10.40 and 12.95. Choose the cheapest currently usable route
   for the destination and current direction, including the first
   edge and connection. Preserve every immutable packet field across
   seven hops. Require exactly one new delivery, then a separate
   reverse selection and authenticated empty phase-one receipt.
   Complete each exchange within 750 ms of the scheduled attempt.
   On the first and third attempts require twelve distinct candidates
   and cost 7 via the primary. On the second require twelve at cost 7,
   six at cost 14 on the alternate, or zero with an explicit
   `NO_AUTHORIZED_ROUTE`, for the three respective modes. A refusal
   must emit no packet. No endpoint receives the fault mode.
5. Without any new advertisements attempt DATA at 17.75 in both
   directions. Require refusal with no candidates despite valid packet
   permissions, unexpired sessions, unexpired advertised UTC lifetimes
   and live carriers. End local processing at 18.40. Allow up to 250 ms
   for a scheduled action to start. Require local event order, unique
   signed report per participant, exact agreement of both link ends and
   the independent tap bytes, C99 syntax checks and offline protocol
   verification. Each later trial must use entirely new public keys.

Stop on the first discrepancy. Retain the failed evidence and publish
a revised procedure in the working branch before retrying. Do not
replace a missing observation with a planned result.

## Evidence format and replay

Work from the repository root with the BCP Python dependencies installed.
The public exercise uses the [ROUTE-003](../route-003/README.md)
topology and [STREAM-004 state encoding](../stream-004/README.md#state-and-issuance).
Replace only the signing and encryption keys, in node order 1 through 42,
with the lowercase hexadecimal pairs in each `bootstrap.json`. Recompute
the state root and checkpoint. The portal and registry are unnecessary.

Each `inputs.json` binds the raw bootstrap and PCAP bytes by SHA-256.
In PCAP order its rows are `[sender, receiver, tx_us, rx_us]`, measured
locally before socket send and after socket receive on the common host
clock. The PCAP contains the bytes observed on a separate socket at the
receiving port. Its timestamps come from the **worker receive logs**,
ordered by time, receiving node, then local event position. Timestamps
are synthetic UTC with microsecond resolution. Preserve ties. The
passive socket supplies no independent latency measurement.

The full log for node N is `node-N.json`. To verify its Ed25519 signature
remove the signature member, sort object keys, encode compact ASCII JSON
with no trailing newline and prepend the ASCII string
`IPvX/ROUTE-005/report` followed by one zero byte. The files on disk have
one final LF. Each event starts with microseconds since the common origin.
The remaining fields in order are as follows.

| Event | Fields |
| --- | --- |
| tx, rx | neighbour, SHA-256 of Ethernet frame |
| omit | intended recipient, SHA-256 of received advertisement |
| choose | zero-based attempt, frame kind, path, cost, unique candidate count |
| deliver | zero-based attempt, frame kind, plaintext SHA-256, local disposition |

An empty choice with cost and count both zero records a refusal. The
supervisor records physical interface counters and process lifecycle
separately. Its file hashes allow consistency checks within the evidence.
The trusted public roster and supervisor originate from the same lab.
The signed event logs and supervisor records stay with the reviewer.

```sh
set -eu
lab=experiments/route-005
python3 -B -m unittest discover -s "$lab" -v
for mode in full primary both; do
  python3 -I -B "$lab/audit_routes.py" "$lab/evidence/$mode" "$mode"
done
(cd experiments/interop-001/goreceiver && GOPROXY=off go test -tags stacklab -count=1 -run '^TestEthernetRouteFive$' -v .)
```

The [first observations](results.md) are for review after recording
predictions. For a fresh measurement, prepare the same image as in
ROUTE-003. The build may need package repositories. The experiments
use only that local image, without external networking. Use a disposable
Linux Docker environment. Keep the output directory including any
partial archive on failure. Each startup creates new key pairs.

```sh
set -eu
lab=experiments/route-005
out=$(mktemp -d)
mkdir "$out/build"
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/ipvx.c experiments/wire-001/ipvx.h \
  experiments/wire-001/capture.c bcp/requirements.lock | tar xf - -C "$out/build"
cp experiments/stack-002/ethernet.Dockerfile "$out/build/Dockerfile"
image=$(docker build --platform linux/arm64 --quiet "$out/build")
for mode in full primary both; do
  bash "$lab/capture.sh" "$image" "$out" "$mode"
  python3 -I -S -B "$lab/unpack.py" "$out/$mode.tar" "$out/$mode"
  python3 -I -B "$lab/audit_routes.py" "$out/$mode" "$mode" --write-inputs
done
```
