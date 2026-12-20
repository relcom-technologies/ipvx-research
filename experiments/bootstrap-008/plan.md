# BOOTSTRAP-008 · Decide a withdrawal after approving the initial state

[BOOTSTRAP-007](../bootstrap-007/README.md) asked each witness to sign two
heights together. Can the existing public assembler and earlier receivers
accept the same records if the witnesses first sign only height one,
exit and decide on a direction in a new process, with one signer absent?

## Procedure fixed before the first series

Use the [previous Go program](../bootstrap-007/profile.md) for all device
operations, roster, questions, assembly and inspection. Device init still
needs its local source argument. Use 1 for every device in both runs.
It does not authorize either witness decision. Replace only the witness
commands. Give each witness a separate temporary directory. No common seed,
live chain, clocks, socket traffic, persistent keys or application data.

Run two independent *sets of test keys* on one host. Use source 1 then 2
for the later decision. Withhold witness 1 then 4 respectively after the
initial vote. This simulates absence by excluding a process. It is not
a physical outage. Use a fresh OS process for each invocation.

1. Initialize four witnesses and four devices. Form the local trust file,
   verify each device enrollment, sign the first height with all four
   witnesses and keep the four public votes. The witness receives no
   direction at initialization or initial approval. Check a wrong pin
   digest, altered enrollment and an unsigned initial state. No decision
   file may exist at this point.
2. Remove the withheld witness from the remaining calls. Independently
   approve a specific successor digest for each of the other three after
   checking the initial quorum. Reject a missing local first decision,
   a two-signature quorum, repeated slots, damaged signatures, the other
   direction's digest and truncated data. Verify all supplied votes.
3. Reopen each surviving witness. Check that the exact decision returns
   the same bytes and a conflicting decision with its own valid digest
   fails. Only votes from the same three slots at both heights go to the
   existing assembler. Reject two votes and crossed directions. Preserve
   all four initial votes separately for audit.
4. Discard disposable private stores. Check both resulting public sets
   with the unchanged Go assembler, legacy Python and Go readers and the
   BOOTSTRAP-007 public audit. Check names and transmission rights for
   both paths. Try a foreign local trust set. Retain the first outcome,
   including any failure. A later change of procedure needs a new record.

## Interpretation

The harness models local approval. A digest supplied by an untrusted
assembler is insufficient in real use. The operator controls the parent
directory and storage. Local locks, checksums and synchronization do not
detect a dishonest owner rolling back or copying the private directory.
The public transcript can prove the content of each vote and the count
of distinct keys. It cannot prove the signing time, process isolation,
custody, a human decision or the actual absence of a fourth signer.
Time, topology, heights, naming and rights use the fixed lab profile.
A pass establishes only compatibility for this staged procedure.
