# ROUTE-009 · In-module verification on a fixed memory budget

## Before comparison

Use the original signed task and [first results](evidence-results.json)
from `7088b40404d5cbeab95d5c0e49370861c089cd23`. The [earlier CPU
exercise](evidence-method.md) calls the host for signature and digest
operations. Build the unchanged C observer, decoder and device with a
provider using Zig 0.14.1 standard library SHA-256 and pure Ed25519
verification. Use a freestanding wasm32 target with no imports, a fixed
upper bound of 512 KiB linear memory and no services from the operating
system. Include the provider, public registry construction, both ports,
observer and single-event buffers in that memory. Report compiled file
size separately. No wallets, signing keys, other services or traffic.

Compile the static active policy and canonical registry template from
the pinned public configuration. Do not include an answer, a transcript
or a table of checkpoints in the image. A trusted loader checks the
whole task.bin digest and identifier before use. Send the original 42
pairs of keys in each section and the events in order. The module must
construct each checkpoint itself. The loader supplies no verified
decisions, cryptographic results or registry hashes to the module.

Run only locally built code. Use a fresh instance per pass. First
process all 82 histories without any changes. In the next pass run
the [paired controls](evidence-pairs.md) before every original frame.
A public check failure must leave the entire observer and output
untouched. Require the exact 3,989 original decisions and port states
on both passes. Check 10,113 successful verifications each time, 3,345
frame digests on originals and 721 extra on copies. Require 3,853
signature refusals and 3,853 direction or source refusals, including
the broadcast exception. Compare the completed files against the
reviewer outside the module and outside the loader.

Check provisioning order, empty and duplicate keys in the section,
a different roster, the checkpoint, a new provision after failure and
both reply deadlines on copies of the original signed prefix. Verify
the memory limit, exports and absence of imports. Rebuild cleanly,
compare the artifact and retain the first evidence of any mismatch.
Keep build stops distinct from trials. State a revised hypothesis before
repeating a failed comparison.

This remains a fixed, synthetic public configuration. The task pin
covers all key tables across histories. Provisioning in a live network
and finality, physical RAM, CPU timing, the host runtime and an outside
implementer are separate questions. No acceptance or deployment.
