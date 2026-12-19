# STACK-011 · Planned witness handover during an Ethernet transfer

This is a live exercise on isolated virtual interfaces with synthetic
keys, state and UTC. No public traffic, blockchain or operating-system
trust store is involved. It extends [STACK-010](../stack-010/README.md)
with the offline [BOOTSTRAP-004](../bootstrap-004/README.md) format.
The test does not assign a new BCP wire version.

## Procedure recorded before measurement

Use one Linux ARM64 container at a time, one CPU, at most 384 MiB,
eight private veth pairs without IP, no external network, no host
mount and no wallet. Drop actor capabilities before key generation.
Use four separate processes, a shared synthetic issuer and local test
clock. As in STACK-010 keep the network and registry labels fixed.
Choose fresh device and witness keys for each trial. Require all six
assignments below in order. A runs Go, B Python, and the other relay
runs the language opposite the indicated Go relay.

| Trial | Sender | Go relay | R fault | Bytes | Switch after activation |
|---|---|---|---|---:|---:|
| a-r-carrier-8193 | A | R | carrier | 8193 | 9 s |
| b-s-silent-8193 | B | S | silent | 8193 | 9 s |
| a-s-silent-8193 | A | S | silent | 8193 | 9 s |
| b-r-carrier-8193 | B | R | carrier | 8193 | 9 s |
| a-r-carrier-1000000 | A | R | carrier | 1000000 | 25 s |
| b-s-silent-1000000 | B | S | silent | 1000000 | 25 s |

1. Enroll under IXP3 and accept height one at test UTC 2000000000.
   The controller gives every device the same owner-selected IXP4
   (116 bytes) as part of activation, after verifying height one.
   Set T to the initial test time plus the predeclared offset. Close all
   input pipes immediately. All subsequent updates travel over Ethernet.
2. Keep the two 5.4 s application pauses and 1.5 s route timer. As in
   [STACK-009](../stack-009/README.md), require at least three signed
   renewals in each pause, lose four requests and four receipts at R,
   and recover all eight over S within 2 s. Require recovery before T.
   The application remains suspended with an empty send window until
   the survivor sessions and routes have been replaced.
3. At T all three survivors must close the old data path independently,
   before receiving any change record. Expect local observations within
   350 ms of T. Withhold the first issuer frame until at least T + 350 ms.
   No BCP traffic may appear between the last recovered receipt and the
   new signed handshakes after S has the replacement state.
4. Send four three-frame rounds on the issuer links in order destination,
   source, S. First send a valid height-two IXU2 under the retiring keys
   and require refusal. Next send a certificate with the same IXR4 payload
   to each intended port (usual BOOTSTRAP-002 Ethernet wrapper, no extra
   slot field). Require no activation from this record alone. Repeat the
   first round and require refusal again. Finally send height two with
   incoming signatures. Delay the frame to S until at least T + 1.2 s.
   Require all three installations by T + 3 s. Use one identical IXB1 body
   at height two including timestamp T. Only the signatures change.
5. The old and incoming certificate masks are 15 and 14. Every IXU2
   carries mask 7. Check both groups' approvals, all selected signatures,
   the device roster, both names, predecessor continuity and the fixed
   local policy. Delete the old sessions and routes, perform fresh signed
   handshakes, finish the transfer and verify the signed content digest.
6. After S holds the final probe, send height three in order S, destination,
   source twice. The retiring signatures must be refused even for this
   correctly formed withdrawal. The incoming signatures must cause S and
   the source to refuse traffic. Require exactly 30 issuer frames, unchanged
   data-link accounting relative to STACK-010 at equal renewal counts,
   matching tap and interface totals and no kernel drops.

The application and failure are scripted, and the two groups belong to
one operator. The experiment covers an interrupted stream at a drained
checkpoint boundary. It cannot establish uninterrupted service, a transition
with outstanding requests at T, durable recovery of a running transfer or
independent authority. The time source is the host monotonic clock anchored
at the test epoch. Stop on the first failed assignment, preserve all
available evidence and record any revised hypothesis before repeating.

The Go 1.26.4 Linux ARM64 actor, compiled with CGO disabled and
`-trimpath -tags stacklab`, has SHA-256
`e618fdd1425d8c9ecb70e0e992d4af38a0ff1e82bb98e88ceda7f61df76eb4d0`.

## Equipment exercise

This unscored exercise in the implementation input archive has the
first two short transfers. Use only the four files in each directory,
the public specifications and the following test inputs. Do not copy
these public keys to a deployed device.

| Directory | Source | Activation origin in PCAP nanoseconds | Stream ID |
|---|---:|---:|---|
| [A through R](evidence/a-r-carrier-8193/) | 1 | 1797638580093600883 | c8668051256ab17ba05fde2f5ad83ae8 |
| [B through R](evidence/b-s-silent-8193/) | 2 | 1797638597136494527 | 9e1f1eb28f2d0478ae7cc5bde841ac45 |

1. Supply `local.bin` (IXP3) and `policy.bin` (IXP4) separately for each
   row. Use [the STACK-010 setup](../stack-010/README.md#equipment-exercise)
   for the device roles, data MACs, registry construction, names, rules,
   stream pattern and retry schedule. Replace its times, stream IDs and
   issuer sequence with this exercise. Parse classic Ethernet PCAP. Limit
   `boot.pcap` to 46,000 bytes and `transfer.pcap` to 460,000 bytes.
   Use the floor of the activation origin in microseconds to compare
   against tap times. Allow one microsecond for rounding. The capture uses
   a separate clock from the simulated header timestamps.
2. Number frames from one. Verify issuer frames 1–12 as in STACK-010
   with the supplied local profile. Check the first signed timestamp
   2000000000 and the owner-selected predecessor. Use test time
   2000000009 to check the switch, and 2000000060 to check the final
   state. Require the exact T from the policy. R (slot 3) exits at
   height one. No state changes for R may appear later.
3. For each of the three survivors process its own slot from each row
   below. D is the destination, O the original sender and S slot 4.
   Frame 16 through 18 each carry an IXR4 certificate directly after
   the 14-byte Ethernet header. Use the same slot addresses and
   experimental EtherType as IXU2. Check their payloads are identical.
   Verify the certificate and the candidate height-two IXU2 together
   under [the handover rules](../bootstrap-004/README.md#verification).

| Issuer frames | Order | Required observation |
|---|---|---|
| 13–15 | D, O, S | Reject height two under the retiring keys without the certificate |
| 16–18 | D, O, S | Check the two groups' signatures and wait for state |
| 19–21 | D, O, S | Reject the repeated retiring-key frames |
| 22–24 | D, O, S | Install height two only after checking the incoming signatures and both names |
| 25–27 | S, D, O | Reject height three under the retiring keys |
| 28–30 | S, D, O | Apply the withdrawal under the incoming keys |

4. Compare the body and support bytes for both versions of each state.
   The 192 bytes starting at offset 191 of each Ethernet frame are the
   only bytes that can differ for the same slot and height. Verify every
   signature under the named group, then check rejection under the other
   group. Matching checkpoint hashes alone cannot distinguish the two.
5. Check the 343 signed data-link frames per transfer in their two phases.
   Frames 1–220 include setup, three route renewals and the eight recovered
   requests. The last of them precedes T. Require silence from this receipt
   through issuer frame 24. Frames 221–343 have the
   new checkpoint and include new sessions, new routes, the remaining
   chunks, three renewals and the final held probe. Match the cleartext
   commitments for the 8,193-byte stream and require the last probe before
   issuer frame 25. Its absence on the next hop is visible on the capture.

Record per-slot decisions and checkpoint identities. The raw captures
alone do not establish which decisions the processes made internally.
Actor observations, signed completion statements and interface counters
are available separately with the reference lab. No observation shows
a real device's reaction to a production clock or authority.

## Measurements on 2026-12-19 UTC

The six trials completed in order at revision
`584e06094760c89c642fb5ead52a19068eff1ff2`. Python and Go replayed all
64,162 data-link and 180 issuer frames. Each signed completion matched
the intended byte count and hash. On the surviving devices we observed
54 refusals of correctly formed messages signed by the retiring group,
including 18 withdrawal attempts. Only the incoming group's withdrawal
stopped forwarding and sending at the end of each run.

All times are in microseconds. Recovery runs from R's stop to the
sender's receipt of the last missing acknowledgement over S. Close is
the latest start of session teardown on the three survivors relative
to T. Start and ready are also relative to T. They show S starting
to install height two and the sender reporting a usable route. The
latter bounds completion of installation at all three devices. Finish
is the sender's completion time since initial activation.

| Trial | Data-link frames | Recovery | Close | Start at S | Ready | Finish |
|---|---:|---:|---:|---:|---:|---:|
| a-r-carrier-8193 | 343 | 1028227 | 5343 | 1212223 | 1225276 | 15686801 |
| b-s-silent-8193 | 343 | 1018911 | 9397 | 1203472 | 1210102 | 15646174 |
| a-s-silent-8193 | 343 | 1026571 | 6380 | 1207782 | 1212655 | 15665245 |
| b-r-carrier-8193 | 343 | 1038139 | 7941 | 1219151 | 1230966 | 15692706 |
| a-r-carrier-1000000 | 31391 | 1028828 | 7318 | 1213049 | 1224469 | 40763837 |
| b-s-silent-1000000 | 31399 | 1024127 | 9957 | 1205845 | 1213526 | 37275759 |

These are process observations. The Ethernet captures separately show
no data-link traffic between the last recovered receipt and delivery
of the incoming state to S. The timing of this deliberately idle interval
cannot bound the time to reject data under load. None of the live actors
was restarted. The Go actor holds the handover state in memory.

## Follow-up conflict tests

The six captures contain one target per change. A separate local test
then supplied two different target identities signed by both authorized
groups for the same plan. In the recorded implementation Go ignored a
second certificate while one was pending. Python logged a pending
conflict and raised an error. Both live actors ignored conflicting
certificates after installation.

The updated actors check a second IXR4 against the original enrollment
even after installing height two. A different fully authenticated target
stops the port, discards pending output and prevents further updates.
A duplicate or a failed signature check cannot produce that stop. Go
tests cover five stages from pending activation through queued output
and four inputs per stage. Python tests cover both pending and active
states and reopen the stored conflict. The Go actor loses the stop on
process exit. Neither actor resumes a running stream after a restart.
These are local tests of a later revision. Replay of the original
captures checks the recorded actors only.


## Offline review

Use Python with the pinned BCP dependencies and Go with the local
toolchain. The [evidence directory](evidence/) holds both local inputs,
issuer traffic and reports for all six trials. It includes the data-link
captures for the four short trials. Without the separate large captures
the default tests check the reports, issuer traffic and signed endpoint
statements for the two long trials.

```sh
set -eu
python3 -B -m unittest discover -s experiments/stack-011 -v
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run '^TestEthernet(ChangeReplay|Rotation)' -count=1 -v ./...)
```

For full replay first verify the capture archive's inventory and set
`IPVX_CHANGE_CAPTURES` to its unpacked evidence directory.

```sh
set -eu
: "${IPVX_CHANGE_CAPTURES:?absolute path to the unpacked evidence directory}"
for trial in a-r-carrier-1000000 b-s-silent-1000000; do
  for f in local.bin policy.bin boot.pcap report.json; do
    cmp "experiments/stack-011/evidence/$trial/$f" "$IPVX_CHANGE_CAPTURES/$trial/$f"
  done
  python3 -I -B experiments/stack-011/verify_change.py "$IPVX_CHANGE_CAPTURES/$trial"
done
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -run '^TestEthernetChangeReplay$' -count=1 -v ./...)
```

## Repeating an isolated trial

Use Bash in a disposable Linux ARM64 lab with Go 1.26.4. The image
build needs package downloads. Review the capture script and container
limits before running. The example runs the first row. Keep the same
source tree and image for the other five rows and repeat the last five
commands with each new label in order. Stop on failure and retain
partial archives. Keys, clocks and signatures vary.

```bash
set -euo pipefail
set -C
out=$(mktemp -d)
build=$(mktemp -d)
source_tree=$(mktemp -d)
git archive 584e06094760c89c642fb5ead52a19068eff1ff2 | tar xf - -C "$source_tree"
cd "$source_tree"
(
  cd experiments/interop-001/goreceiver
  export GOPROXY=off GOTOOLCHAIN=local
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags stacklab -o "$build/stacklab" .
)
printf '%s  %s\n' e618fdd1425d8c9ecb70e0e992d4af38a0ff1e82bb98e88ceda7f61df76eb4d0 "$build/stacklab" | shasum -a 256 -c -
COPYFILE_DISABLE=1 tar -cf - experiments/wire-001/ipvx.c experiments/wire-001/ipvx.h \
  experiments/wire-001/capture.c bcp/requirements.lock | tar xf - -C "$build"
cat experiments/stack-002/ethernet.Dockerfile > "$build/Dockerfile"
printf '\nCOPY --chmod=0555 stacklab /usr/local/bin/stacklab\n' >> "$build/Dockerfile"
image=$(docker build --platform linux/arm64 --quiet "$build")
trial=a-r-carrier-8193
bash experiments/stack-011/capture.sh "$image" "$out" "$trial"
mkdir "$out/$trial"
tar xf "$out/$trial.tar" -C "$out/$trial"
python3 -I -B experiments/stack-011/verify_change.py "$out/$trial"
```
