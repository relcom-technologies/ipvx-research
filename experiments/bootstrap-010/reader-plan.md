# BOOTSTRAP-010 · Compare readers before suggesting a timer

Freeze [reader.md](reader.md) and the [assembly definitions](../bootstrap-009/assembly.md)
before implementation. An internal agent will implement the reader in
Go using only the two texts as protocol input. Separately implement a
Python reader using the project libraries. Compare their first results
against predeclared verdicts, including all 24 measured release points.
Use the retained public bytes. Check duplicated, delayed, incomplete,
restored, conflicting and damaged inputs, as well as equality and
uncertainty at both signed deadlines and the beginning of H2.
Record mismatches before correcting or rerunning. Retain the source
fingerprints and reproducible offline inputs. Exercise the sender and
reviewer instructions separately. Neither implementation is an external
operator. This exercise does not set a protocol timer, measure a device
clock or demonstrate interoperability of an entire stack.
