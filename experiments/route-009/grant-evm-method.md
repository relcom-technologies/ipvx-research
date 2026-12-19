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
