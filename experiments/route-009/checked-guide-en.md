# IPvX · ROUTE-009 · signed local event exercise

This is an experimental interoperability task for a two-port router.
It can be completed offline with standard cryptographic libraries. The
test uses public data and needs no account, access to a project network,
private key or reference implementation.

## What to do

1. Check the SHA-256 of exercise.zip against the separately supplied
   digest. Extract it into an empty directory. Begin with START.md.
2. Implement the public frame checks and the two-port state transitions
   using only the supplied files. Use the specified local times. No
   packets should be transmitted. If a public check fails, record the
   first failing section, device, local record and reason. Retain the
   first outcome before making any change.
3. On success return only answer.bin and a short build note. Include the
   source revision or digest, compiler and platform, command line, first
   outcome, assumptions and any corrections. Keep private information,
   tokens, account details and private network addresses out of the note.

## Clarifications for the signed task

These notes supplement the original task at project revision
`fdabb2fc2b63a61930e71c979e9f4e17a818cdca`. The ZIP bytes are unchanged.
These notes are outside the exercise identifier.

- START.md governs the identifier, order of input files, sections, key
  tables, history counts and time prefixes. The older identifier and
  single-stream framing at the start of the input section in links.md
  apply only to the earlier exercise. For this task use links.md for
  the event body, port rules, decision codes and 201-byte answer row.
  Copy the new identifier once. Do not copy the profile or section
  headers into the answer.
- The probe mask describes port eligibility under the boot and recovery
  rules. Compute it even when an immediate response is owed. The
  obligation still constrains the next permitted action. A set bit
  does not permit another send to precede a required response.
- A public transcript kept by the observer across a restart serves
  only to check a frame's origin. Reset both ports of the device.
  Neither a correct signature nor the existence of an old transcript
  makes a session current.

## Identifiers

| Item | SHA-256 |
| --- | --- |
| exercise.zip | `1ef60992d421c0c9424ed1afde117a781e31d94e78a9342d9ed5adb600b6a1c3` |
| Exercise identifier per START.md | `be68dc5ec6cb9613d1a3553e73ddbc054a57f93d11e3f6294d7a02b712d0467b` |

Report ambiguity in the instructions independently of implementation
errors. This task measures an experimental profile and conveys no
conformance certificate or grant of implementation rights.
