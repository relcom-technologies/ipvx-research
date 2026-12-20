# ROUTE-009 · Local decisions on signed frames across a registry update

## Method fixed before the comparison

Baseline `64bad9da4bed5de0f15565213c52f5c5490963a1`. The [existing public port](port-exercise.md)
uses a static registry. The [publication task](propagation-exercise.md)
predicts full-path results from a schedule. Give device authors a separate
[local exercise](updates-exercise.md) with only the signed input frames
and local snapshots available at two routers.

Use all 512 schedules in the [recorded publication series](propagation-method.md).
The global outcomes of these recordings were already known before
designing this comparison. Verify each recording and its effective
contract input with the public replay. Extract a fresh independent row
per observer at nodes 8 and 14. Include handshake evidence in both
directions, incoming ROUTE and transit frames, plus one explicit local
installation. Sort by local time with installation first on ties.
Give neither router the actual outgoing transit frames, decisions or
remote journals. Use an isolated local Go receiver with its existing
signature, session and policy checks. Preserve its first output before
comparison. Use a separate reviewer answer built from the full verified
recordings. For every FORWARD require the actual signed next hop.
For a denial require no outgoing copy. Repeat with a different set of
signed recordings of the same schedules and compare normalized answers.
Retain negative results and state a new hypothesis before repeating.

Expect 1024 observer histories with 6144 handshake observations,
4096 incoming ROUTEs, 968 DATA and 728 RECEIPTs. Predict 1664 permitted
transit hops and 32 local refusals, divided equally between DATA and
RECEIPT. Check where the refusal moves when the local update coincides
with reception or follows it by one microsecond. Verify task separation
and compare every answer byte. Project Go and Python implementations
share one operator. This compares local decisions, without measuring
active forwarding by the observer, production clocks or live finality.

## Findings on 2026-12-20

The procedure and [observer instructions](updates-exercise.md)
were fixed at `5847e8093a37a360c1d249dcb18aa1ee12a39e4c`.
The [exporter](updates_kit.py) and [Go observer](../interop-001/goreceiver/route_nine_updates_test.go)
used `c4f5cf14d6d8b925eed3b0331aab7372f6c2015e`. The observer reused the project's
Go receiver and handshake checker. A separate context of this assistant
wrote the adapter with the anticipated aggregate counts already known.
The first Go answer was retained before opening the answer archive.
This was a cross-check within one project.

For each of two recorded series, the exporter first verified 512 full
signed exchanges and their local declarations. Each of the 1024 local
histories contained two three-frame handshakes and four incoming ROUTEs.
A frame on the shared link can appear in both handshake histories.
Only the receiving observer got a copy of each transit packet.
The Go receiver checked both session transcripts, installed each on
CONFIRM and kept inbound sequence floors through the change to L.
The next-hop comparison used the full replay, which already verifies
the outgoing signature, direction, time and immutable packet bytes.

| Incoming kind | Decision | L = 1 | L = 2 | Per series |
| --- | --- | ---: | ---: | ---: |
| ROUTE | CACHE_ROUTE | 3968 | 128 | 4096 |
| DATA | FORWARD | 768 | 184 | 952 |
| DATA | POLICY_DENIED | 0 | 16 | 16 |
| RECEIPT | FORWARD | 256 | 456 | 712 |
| RECEIPT | POLICY_DENIED | 0 | 16 | 16 |

Both 5,792-line answers matched the reviewer byte for byte, including
the local checkpoint height. All 1,664 permitted transit decisions in
each series corresponded to a recorded signed next hop. The 32 refusals
had none. The counts apply to these two positions on the path.
Other routers and endpoints made additional decisions.

### A one-microsecond difference

Times here are **scheduled**, in microseconds on the fixture clock.
In case 71 node 8 installed L at 6,780,000 just before processing
DATA at the same instant. It refused the packet. In case 72 the
installation came at 6,780,001. Node 8 still used height 1 for the
packet and forwarded it. Node 14 saw height 2 and refused at 6,790,000.
On the reverse journey in cases 119 and 120 the corresponding RECEIPT
refusal moved from node 14 at 6,860,000 to node 8 at 6,870,000.
The assignment makes the installation order explicit. These examples
give no bound on clock precision or real revocation latency.

### Evidence and reuse

The first comparison used the propagation workflow rehearsal. The
repeat used the original public [first propagation recording](propagation-method.md#evidence-identifiers).
Use the **repeat** task for the published first recording. New random
session and packet identifiers change the task digest.

| SHA-256 input | First comparison | Repeat |
| --- | --- | --- |
| Source manifest | `d32934bcf0e39a3a84bf153b0949c910eaddf79398de7df5ceb2539a67857143` | `e0a17de11f2bcaa7cbcf84380aa261e71e329f68f26bdeabf42d76eb699544de` |
| Task ID | `ced5ea14759b0528df8baa46ef4b2aa0429693cabd9994c3be8de302dd201c68` | `86aa1275717e6e0ad271adf5176d8f79fe8c57d6a495ecf31dbf3c2507c3eaac` |
| exercise.zip | `3419bebfb12da2af07a36172984f4b6d9949496b1559751f4898431d4405b33f` | `1484078d90f4a339ea4aba1b3c6be4fbc436c5cd73b4fb9b275a17f6fa7355c8` |
| review.zip | `f4b1edfbbfe6475c3b0a4911b19088d75195a606cc1350244667f83ba53c70ec` | `4d87be48afc80911bac358ef9697457fe8c15d013e642884d3fc57643e0ee65f` |

Both outputs were 168,818 bytes with SHA-256
`0becd7a4f6488dec87f4082d1088ae1c07e6b85827a62c80edebb7eaedcbdcb6`.
The [comparison script](updates_check.sh) and [projection tests](test_updates.py)
at `c060cea923b961c0d8eb7b2c295d15054c79e3b1` cover local visibility, installation
order, reported heights and outgoing frame presence. The implementation
takes preauthenticated snapshots as fixture inputs. Wire evidence alone
cannot establish the local installation time or why a router stopped.
An external implementation and an active router emitting its own signed
next hop under changing permissions remain open.
