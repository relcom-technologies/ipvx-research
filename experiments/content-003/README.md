# CONTENT-003 · Cold start by browser request

## Procedure before measurement

Can the [CONTENT-002](../content-002/README.md) browser exercise start
without installed name proofs, checkpoint bodies, peer addresses, routes
or sessions at the three participants? Can one corrupt name proof stop
all application traffic before a data session is set up?

Run one isolated temporary Chrome profile per permission worker (Python,
then Go). Keep the same loopback-only HTTP listener, host rules, local
capability, no-store responses, script policy and test page. Permit one
new transfer ID per request. Observe all top-level responses and count
browser DNS transactions for test names. No ordinary DNS fallback,
public registry, wallet, production application or machine-wide settings.

For each eligible request start a fresh disposable Linux ARM64 container.
Use the [STACK-013](../stack-013/README.md) image, CPU, memory, process,
privilege and filesystem limits. No external network or host volumes.
Add the four private links from [BOOTSTRAP-002](../bootstrap-002/README.md)
to the four data links. Require no IP addresses or routes and no drops.
Compare captures with Linux counters on all 16 interfaces and remove
the temporary links before reporting success.

* The provisioned inputs are the public IXP3 (312 bytes), IXP4 (116
  bytes), device keys, slot assignments, test time and resource name.
  These include a pinned initial checkpoint **digest**, witness keys,
  device pins and a successor policy. They do not carry the full state.
  Use the public [INTEROP-004](../interop-004/cases.json) fixtures.
  Give the file containing the updates only to a separate test issuer.
  Do not pass an installed snapshot or the file to the endpoint process.
* On each of A, B and S in that order, issue a fresh IXQ2 challenge
  and check the IXE2 signature and pinned device keys. Send the slot's
  initial IXU2, its IXR4 handover proof and then its second IXU2.
  Use histories 2, 12 and 32. Validate both checkpoints, all name proofs,
  the handover and the local policy. Use each participant's own received
  update. Feed the S records to a separate permission worker starting
  with empty storage. Require D2 before handshake or application traffic.
  Keep R silent. Capture every enrollment and update on the receiving
  interface. Only the issuer and peers get prebound protocol descriptors.
* Use synthetic time 2000000000 for D1, 2000000009 for the planned switch
  and 2000000010 for D2. Preserve browser order and record tap times
  independently of the synthetic protocol clock. A and B share one
  Python process with the relay. The laboratory supervisor controls all
  actors. The issuer uses pre-signed public examples. This does not
  measure consensus, freshness of a live registry or clock discovery.

| Browser action in one tab | Expected HTTP | Bootstrap frames | Data-link frames |
|---|---:|---:|---:|
| First navigation | 200 | 15 | 164 |
| Reload with conflict after chunk one | 409 | 16 | 17 |
| Reload with fresh provisioned inputs | 200 | 15 | 164 |
| Reload with damaged B update | 503 | 10 | 0 |
| Missing host | 404 | 0 | 0 |
| Missing path | 404 | 0 | 0 |

For conflict, trigger delivery of a second IXR4 (history 36) to S only
after the next DATA has reached S. Use a single out-of-band fault trigger
byte carrying no state. At synthetic time 2000000011 require WAIT_SYNC
then REJECT and no file. For the damaged B update, change only the last
byte of B's D2 proof support by XOR with one. Stop before S enrollment.
Expect no article after either refusal, no partial files and no automatic
retry. The third navigation is a new installation, not conflict recovery.

All four successful displays across both workers must match the pinned
document. Verify captures and browser bindings offline. Use Go and
Python to replay the evidence. Both checks share one operator and
authorship. Retain the first failed attempt and record the revised
hypothesis before any retry. The local browser leg uses IP. These
measurements cannot show end-to-end independence from IP or DNS at
other sites or remove the need for local trust provisioning.

## Result on 2026-12-19 UTC

The [procedure](https://github.com/relcom-technologies/ipvx-research/tree/57f762d8369c0f2bfb35b66c272118032ac8ec3d/experiments/content-003)
preceded the [run](https://github.com/relcom-technologies/ipvx-research/tree/f2f4ba0c9ef4f78e3464b6710a057f8115e236a7/experiments/content-003).
Both first series finished. The [Python](evidence/python/browser.json)
and [Go](evidence/go/browser.json) labels select the permission worker
used at S after a successful bootstrap. The issuer, three participants
and test controller share one operator. Each bad update stopped at B
before either version of the permission worker was started.

| Action | Python bootstrap + data frames | Go bootstrap + data frames | Result in each tab |
|---|---:|---:|---|
| [First load](evidence/python/first/report.json) | 15 + 164 | 15 + 164 | 200, 4,788 bytes |
| [Conflict](evidence/go/interrupted/report.json) | 16 + 17 | 16 + 17 | 409, no document |
| [Fresh state](evidence/go/reopened/report.json) | 15 + 164 | 15 + 164 | 200, 4,788 bytes |
| [Damaged proof](evidence/python/untrusted/report.json) | 10 + 0 | 10 + 0 | 503, no document |
| Missing host and unsupported path | 0 + 0 | 0 + 0 | 404 for each |

Across both series, the 112 issuer-link and 690 data-link frames agreed
with the Linux counters. No drops were reported. The 22 enrollment
nonces were distinct. The 15th bootstrap record preceded application
setup on every accepted start. In each interrupted case the conflicting
certificate at S followed the last incoming DATA. In the two damaged
cases the first proof (`one.lab`) remained valid. The second (`two.lab`)
gave ROOT_MISMATCH. The complete snapshot was withheld. S never enrolled.
No application request ID went over Ethernet in those two attempts.

All four successful renders matched the original
[CONTENT-002 PNG](../content-002/evidence/page.png) on the same host.
The [Python](evidence/python/net-counts.json) and [Go](evidence/go/net-counts.json)
browser logs recorded six TCP attempts each, all on loopback. Neither
recorded a DNS transaction or UDP send. They include six and five UDP
connect events respectively, all for port 443. Only aggregate counters
are public. Replay cannot verify the private logs or exclude unrelated
traffic elsewhere on the host. This experiment uses synthetic time,
one operator and a local issuer with pre-signed examples. It has no
live finality, independent domains or physical-router measurements.

## How to implement the exercise

1. Start with the two hex fields in [provision.json](provision.json)
   and your assigned test device keys. The IXP3 and IXP4 formats are
   specified in [BOOTSTRAP-003](../bootstrap-003/README.md) and
   [BOOTSTRAP-004](../bootstrap-004/README.md). The operator supplies
   the network, namespace, witness and device pins, the digest of D1
   and authorization for the change. Never learn these from navigation.
2. The [issuer](issuer.py) gets the INTEROP-004 fixture file on its
   standard input. The private container copy is unlinked before the
   two participant processes start. The [peers](cold_peer.py) receive
   the envelopes through prebound sockets. Each IXR4 uses the same
   Ethernet header as IXU2. Verify IXQ2 and IXE2 as in BOOTSTRAP-002.
   Require both signed states and their support data per slot. The
   programmed sender and receiver share public device seeds. File and
   process separation here tests the delivery route, not adversarial
   isolation between operators.
3. Use the [browser exercise](../content-002/port.md) after activation.
   The fourth request binds the refusal to the current navigation.
   Report a registry verification failure separately from the rejected
   transfer. Never reuse the previous page or issue a DNS fallback.
   Check counters on all links. Keep dummy error text out of the byte
   count of user content.

## Reproduction

From the project root use the dependencies in
[CONTENT-002](../content-002/README.md#offline-replay). No network,
container or browser is needed for review of the public evidence.

```sh
set -eu
lab=experiments/content-003
python3 -I -B "$lab/replay_cold.py"
python3 -B -m unittest discover -s "$lab" -v
node --test experiments/content-002/test_endpoint.mjs
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -count=1 -run '^TestEthernetColdNavigationReplay$' .)
```

For a fresh local attempt follow the [CONTENT-002 preparation](../content-002/README.md#fresh-trial-on-an-isolated-local-test-machine).
Use the isolated local image, Chrome, Node 22 and Playwright 1.56.1.
Replace the navigation and review commands with these. The additional
argument selects the fresh issuer on every request. Keep the directory
private, including the browser logs. Extract counters only. A different
browser build may produce different pixels and UDP event counts.

```bash
set -euo pipefail
umask 077
lab=experiments/content-002
node "$lab/navigate.mjs" "$out/cold" "$image" --cold
python3 -I -B experiments/content-003/replay_cold.py "$out/cold/evidence"
for w in python go; do
  python3 -I -S -B "$lab/net_counts.py" "$out/cold/$w.private.json" --cold
  cmp "$out/cold/$w-first.png" "$out/cold/$w-reopened.png"
done
shasum -a 256 "$b/portlab"
```

Compare the permission worker digest with the local binary. The recorded
image uses the same Go binary as STACK-013. Use a new directory per run
and retain first failures before considering a retry.
