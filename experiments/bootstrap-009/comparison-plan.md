# Cross-check a change of signing subset

## Question

The first [local trial](plan.md) kept four first votes but used paired
sets of three for the original public capture. The relay received four
votes at height one and three at height two. Can a public assembler
preserve **every** signature independently for each height? Do the two
old provisioning readers still agree with that output? The four trusted
keys and three-key threshold remain fixed. This is a separate offline
compatibility comparison on already signed public data.

## Procedure frozen before comparison

Use only the [assembly contract](assembly.md) as protocol input for a
fresh C99 implementation written by an internal agent. Keep that
submission before comparing outputs. Separately extend the existing Go
assembler with explicit split commands. Give both programs only public
inputs. The C program receives the direction as its only argument.
Go receives `assemble-split` followed by that direction. Retain the
legacy paired commands and all earlier examples.

1. For each direction use the four complete pairs of BOOTSTRAP-007
   and cover all 25 ordered pairs of eligible masks (7, 11, 13, 14,
   15). Exercise different input orders at the two heights. Include
   the two four-to-three cases recovered in BOOTSTRAP-009. Rebuild
   the reference using public capture frames and signatures only.
2. Reject invalid counts, repeated slots, missing and trailing bytes,
   altered votes including a fourth signature, wrong direction, foreign
   local data and changed enrollment. Require empty stdout on rejection.
3. Compare every capture byte, including PCAP lengths, timestamps, order,
   all emitted signatures and name proofs. On success check the identities
   using the Go split inspector and the unchanged Python and Go
   BOOTSTRAP-003 readers. For the two recovered decisions compare the
   actual initial and successor envelopes supplied to relay 4. Check
   changed reports, foreign pins and bad signatures separately.
4. Save the first comparison including any mismatch. Changes after
   failure require an explanation and a separate follow-up result.
   Supply the input material and reviewer material separately for
   a future external developer. Do not execute code from a submitter.

The controlled in-house C build tests the handout. It cannot establish
independent authorship by another organization, real operator custody,
network finality, resource limits of hardware or acceptance of IPvX 1.0.
