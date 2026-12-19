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
