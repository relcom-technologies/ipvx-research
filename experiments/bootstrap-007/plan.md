# BOOTSTRAP-007 · Create a four-node registry without pooling keys

## Question

Can a device maker and the operators of a test registry produce a new
[BOOTSTRAP-003](../bootstrap-003/README.md) transcript without sharing
an initial seed or giving a coordinator a signing key? Can the original
Python and Go readers accept that transcript unchanged? Test the exact
[operator procedure](profile.md) with one new process per invocation,
separate local key stores, and public inputs to each assembly step.

Keep the existing wire format and the fixed four devices, topology,
two names, public rule derivation and timestamps. Vary the network,
naming registry, witness and device keys. Only the device can answer its
challenge. Each witness must check all enrollments and compute both
checkpoint bodies locally, including the registry and naming commitments.
The coordinator may receive signatures only for the two fixed bodies.
The witnesses approve a test pair in advance. This does not measure a
live withdrawal or provide a general-purpose signing service.

## Procedure frozen before the series

1. Build the new tool with only the Go standard library and local
   source, module download disabled. Build the previous Go reader
   separately. Use the existing Python reader and an additional
   public evidence audit. Run local unit and negative tests first.
2. Run source 1 then 2. For each, use a fresh network and namespace,
   four newly generated witness keys and four fresh device key pairs.
   Keep the private stores outside the evidence directory. Model an
   independently agreed roster on one host. Use each role's own
   local copy to reproduce the 312-byte pins and verify its own entry
   before binding. Generate four distinct public challenges.
3. For each source assemble with witness masks 7, 11, 13, 14 and 15
   in that order. Submit votes in descending slot order. Repeat the
   assembly with ascending votes and require byte equality. Require
   the same two identities across subsets, two distinct heights,
   valid names at both heights and agreement of all readers.
   Compare the opposite-direction permission with the removed one.
   Retain all ten resulting sets of six public files. These are
   constructed Ethernet records, never observations from a wire.
4. For each source try every two-witness subset, repeated votes,
   a damaged signature at each height, a vote attached to another
   slot, the other withdrawal direction, a changed enrollment reply,
   a changed challenge, key reuse between roles, a wrong pin digest,
   rebinding, pre-bind signing, exchanging roles, a foreign source
   and input suffixes. All must refuse without writing public output.
   Test each stored transcript with a different trust root as well.
5. Reopen each public set after disposal of the temporary stores.
   Verify its inventory and signatures. Repeat the two old readers
   and the new inspector. A masked-out witness need not respond.
   Check the reviewer against mutated copies. Record counters, tool
   versions, revisions, hashes and limits. Stop on the first unexpected
   result and record it before changing the procedure.

One operator and one computer control all roles here, including the
temporary directories. Process separation alone does not establish
physical key isolation, external authorship or separate administration.
No live network, chain, external services, deployed account, protocol
allocation, wallet or host configuration change. Use disposable keys only.
