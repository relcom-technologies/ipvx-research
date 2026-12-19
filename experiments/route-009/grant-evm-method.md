# ROUTE-009 · Testing grant changes using the project's contract code

## Procedure before execution

The [192-trial comparison](grants-method.md) at
`44300efd85c4c1a3e82de74a33b0bf5eed6b89ed` reproduced the sender results across two
sets of fresh keys. The first model uses two grants listing all 104
directed edges. Its unused-edge withdrawal changed both grants. That
initial model exceeds the write limit of 64 edges per grant and the
reader's 64-edge selection limit. Check the same endpoint decision
with actual rule IDs and effective views produced by the project
contracts on a smaller catalogue. Keep these measurements separate.

Run the Solidity contracts only through [MemoryEVM](../../contracts/bcp02/test/evm.mjs)
with the existing offline preload. Use the project lock, no install
scripts, no providers, external accounts, transactions or remote reads.
Supply deterministic public test registrations. Construct NodeRegistry,
TransitPolicy and ConnectionPolicy locally. Register 42 nodes and
establish the primary and backup of index 1 in both directions. Each
seven-hop path has two endpoint nodes and six routers. Obtain consent
for the 28 directed edges and also for edge 18 to 12 outside those paths.
The endpoint grants must contain only the 14 permitted edges in each
respective direction. Read each effective node, owner, edge, connection
and every combination of connection and edge via allowsEdge.

Compare the unmodified state with six isolated changes. Register a 43rd
node, withdraw the 1 to 2 or 2 to 1 connection, transfer ownership of
node 2, withdraw edge 14 to 8 from the middle of the primary or withdraw
the unlisted edge 18 to 12. Use the same initial state for each change.
Also test a higher synthetic checkpoint over the same read results.
Validate returned terms and effective memberships before transmission.
Do not translate contract rule IDs into topology labels.

For each of those eight cases run each sender and both policies. Use
32 separate offline Python runs. The 14 active participants use the
BCP core with real signed frames and synthetic checkpoints. Establish
the 14 links and announce both paths in both directions. Offer block 11
at 6,500,001 µs while no route survives. Renew both directions of the
primary at 6,750,000. Install the selected L on every active participant
under the local guard before any DATA. Recheck the request one microsecond
before the exclusive deadline. Retain the original packet checkpoint C.
Require a matching request, delivery, authenticated receipt, exact bytes
and no second start on success. A refusal must leave no application
journal rows, pending work or application traffic.

Expect 2 starts on the original policy, 8 on the paired policy and 22
discards. Both start with no change. Only the paired candidate should
continue across height advancement, the new registration or withdrawal
of the unlisted edge. Neither may send in either direction in the four
cases involving the two grants, destination ownership or a listed edge.
Expect 2,828 sends including 42 handshake frames, 28 initial and 14
renewal frames per run, plus 14 frames per successful exchange. Compare
fresh runs using complete effective-view identities, normalized public
decisions and counts. Keep any first failure and revised hypothesis
before rerunning.

The EVM supplies rule IDs and effective state. Topology time, trust,
block ancestry, state commitments and synchronization are simulated.
This is a functional contract and protocol check with one operator,
without a chain adapter, network interfaces or an independent supplier.

## Results from the local EVM

The [procedure](grant-evm-method.md#procedure-before-execution) was committed at
`4ec2aced9e6ef24ee82594d9c605df75aa2b0d67` before the
[contract sampler](grant_evm.mjs), [conversion](grant_contracts.py)
and [endpoint run](grant_evm.py) at
`230b285361915259d5fe3a5634dfb9e4cd661b6c`. The first run used that
source. The second incorporated the base branch at
`bd86a6366842ac8ed24cac4a889eff6310ff4d09` locally.
Both used Node.js 22.20.0, Python 3.13.1 and cryptography 50.0.2
on Darwin arm64. Preparation initially lacked a cached dependency
(ws 8.21.0). A locked install with scripts disabled populated a
temporary cache. The second install worked offline. Both contract
runs used the project's offline preload.

Seven separate EVM instances returned the expected node, edge and
connection records. All 58 membership reads per instance agreed with
the expected sets. The extra height case reuses the initial read at
a new synthetic height. Each cell below shows completed deliveries
out of two origins per policy, in **each** run.

| Effective change | Original | Paired grants |
| --- | ---: | ---: |
| None | 2 | 2 |
| Height only | 0 | 2 |
| Registration of node 43 | 0 | 2 |
| Connection 1 to 2 withdrawn | 0 | 0 |
| Connection 2 to 1 withdrawn | 0 | 0 |
| Owner of node 2 changed | 0 | 0 |
| Listed edge 14 to 8 withdrawn | 0 | 0 |
| Unlisted edge 18 to 12 withdrawn | 0 | 2 |

The candidate started six additional exchanges. On withdrawal of
14 to 8 the effective reverse grant lost a member, even with its own
version unchanged. Withdrawal of 18 to 12 left both grants intact.
This distinction explains the different unused-edge result in the
[larger synthetic catalogue](grants-method.md#observed-comparison).
The outcome depends on effective membership. Merely checking whether
the selected path happens to use an edge would answer a different
question.

Each series produced 2,828 sends (1,811,348 bytes), including 70 DATA
and 70 RECEIPT forwards across ten completed exchanges. The local
participants checked the application bytes and journal entries and
found no starts or retained requests in the other 22 trials. The
[public replay](grant_evm_review.py) verified the signed sequences,
immutable ciphertext and declared timing for all 32 records per set.
It can observe silence after the announcements. It has no independent
access to the sender's local reason, installed state or plaintext.

### Reproducible evidence

The registration file, effective reads and [observations](grant-evm-first.json)
matched byte for byte, including after separating replay from execution.
The first two rows hash the exact files including LF. The third hashes
the canonical public trace dictionary. Each raw manifest covers only
the 32 recording files in filename order, with lowercase SHA-256,
two spaces, filename and LF per line.

| SHA-256 input | Value |
| --- | --- |
| effective.json, both runs | `f55b4ae63be83302959742e9cb534a2c2251fa6433af0dbc22881c2bb0204bf9` |
| observed.json, both runs | `75a1bf5e65263ab8f6b25d437cdedcd7f8bbc32f4e7354cc396ec4367f14846e` |
| Public trace, both runs | `0ff970517f7d308e2a0a142a7b08e1754069fd04052c4e7cc465b0e4eb0f228f` |
| First manifest | `ef420c9f9743f84e2cecac6452ba562c4439798a0e54f179a2b0fb648425f1f8` |
| Repeat manifest | `ad27f53fe2c9fb5353a9e8a25c0c18b36e1eab15a1ff83200274e0fe7f7c801c` |

See [reproduction commands](README.md#reproduce-the-registry-update-series).
This comparison uses an in-process Python topology and simultaneous
installation at all 14 participants. It leaves propagation delay,
divergent observations, physical routers and independent implementation
open. No Sepolia read, deployment or network result is implied.
