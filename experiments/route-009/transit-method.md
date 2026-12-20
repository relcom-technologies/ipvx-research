# ROUTE-009 · In-flight delivery during live link changes

## Procedure before trials

Use the [previous active image](active-window.md) at
`96edfca4b7c48083e08fd842d4bebe7831fed334`, SHA-256
`0807f8141cb648c75f820dded1a4491e176e4dbd9bf7d5968423e733d25a1034`.
Keep the Go event horizon of 27 seconds and the original port-v1
workers unchanged. This is a new, offline component queue. It uses
the original static 42 registrations with fresh test keys in every
trial. Only the eight nodes on 1–3–4–7–13–19–22–2 participate.
The two middle routers each run in a separate process. Use all nine
ordered pairs of WebAssembly, JavaScript and Go, in that order.
Python drives endpoints and four other relays. No network, external
programs from contributors, service credentials or chain reads.

Each placement first runs a steady control and then a renewal case.
Open all seven links. Keep the two routers, their central session,
the edge devices, identities and checkpoint running throughout.
Only in the renewal case, Python fixtures 4 and 19 proactively start
fresh, signed negotiations with 7 and 13 once a second. This choice
of renewal timer is a test stimulus. It does not change discovery,
introduce a normative timer or simulate a reboot. Both sides retain
the existing session while waiting. The fixtures finish each new
handshake when their delayed CHALLENGE arrives. Require the signed
short return on the new session before using that port again.

Use 24 rounds starting at 2,500,000 microseconds, one second apart.
Refresh ordinary advertisements from both ends 125,000 microseconds
before each round. At 125,000 after the start send requests in both
directions. In even rounds hold both DATA frames on the central link.
In odd rounds hold both returning RECEIPTs there. At 250,000 and
375,000 finish the two outer renewals, left first in even rounds,
right first in odd rounds. At 500,000 release the central frames.
Finish both round trips. At 625,000 send a second request from each
end and deliver both receipts immediately. The steady control uses
identical traffic and central delay with no outer negotiation.
Use full-size 208-byte requests and phase-two receipts carrying the
request digest. Compare every plaintext at the live endpoints. The
offline check can verify only public signatures, bindings, ordering,
selected sessions, path and immutable bytes.

## Expected observations

For each placement and mode require 96 requests admitted as new,
96 matching completed receipts, 48 queued frames, 120 consecutive
sequenced frames per direction on the same 7–13 link, and two clean
process exits. Expect 1,701 Ethernet transmissions and seven distinct
sessions in the control. Expect 1,893 transmissions, 55 distinct
sessions including 48 replacements, and 48 short returns in renewal.
Each held leg must span an old incoming outer session and a new
outgoing one during renewal. The first sequenced transmission in each
direction of each new session must start at one. Both transit routers
must remain ready even while waiting for confirmation.

Compare the entire normalized frame history and readiness observations
across placements within each mode. Compare the user data and receipt
outcomes of both modes. Keep first results, including the first
failure and last completed stage, before changing code or repeating
a trial. Preserve build and controller failures separately. Record
any revised prediction before repeating. The wall-clock limit is
for the harness only. No path diversity, general loss tolerance,
performance, physical interfaces or independent operators are claimed.

## Ordering within a clock tick

Before execution, check transmission order separately from delivery
order. A receipt must not overtake another request held on the same
central direction. For the two concurrent round trips issue both
requests and deliver both before emitting either receipt. Keep origin
order 1 then 2 within each phase. In even rounds resume both requests
before either receipt. In odd rounds complete both requests before
holding the receipts. The last two exchanges in each round are serial.
This resolves a scheduling ambiguity during implementation, before
measurement. No such reordering was tested or observed.

## First result and supplement before repeating

At `78ea853990b9d5670a3f0b4f712a5bf03a3ea753` the
[first 18 trials](transit-first.json) matched across all nine
placements per mode. Both modes completed 96 exchanges per trial
with the same delivered-content digest. All 36 processes exited
cleanly. The 1,512 public keys were distinct. The local reviewer
checked every transmitted session against a public replay of the
seven links. The first summaries counted central delays and total
sessions without explicitly counting the changes during each delay.

Before repeating, report the two outer session IDs observed on
each side of the central delay by comparing their equality, keeping
the central session unchanged. Require both outer links to have
changed on all 24 DATA and all 24 RECEIPT waits in renewal, neither
on any wait in the steady control. Retain the original send and
arrival instants, frame order, wire bytes and normalized digest rules.
Recheck all first recordings. Require identical summaries except
for the additional change counts. Then use fresh keys for another
full series. Compare the live outputs against the original digests
and check the new recordings via a separate extracted reviewer.

For controls on a copy of the public record, expect rejection of
incorrect release time, missing row, interchanged directions,
inconsistent mode, wrong registered key or changed signed bytes.
Exercise both held kinds. A refusal of a changed record does not
demonstrate the live device's behaviour on that input.

## Reader setup before the second replay

The first invocation of the additional series reader stopped at
`series fields`, before reading any frames. Reader SHA-256
`5c10b0ab6e4bcc194af8ebea904788e3d446917d3d49b64e02acc0a7be7a3ab5`
compared the four generated fields with a published document that
also labels its source revision. All four original values agree.
Check that exact revision separately, then compare the four fields.
Expect all 18 original files to pass the same checks. This is a
summary-reader error. No live rerun, trace change or new observation
about session behaviour resulted from that stop.

## Repeat from separate packages

At `80b4d3ca7362ec7390005c5706f2f8b944616c2d` the corrected
reader matched the exact original summaries and all 18 original
recordings. In renewal, both outer session IDs changed during
every delay. The central ID never changed. Each control trial
kept all three IDs. All twelve modified copies were refused.

At `91fe6b87bc3459bb0c12115a7def11a6810f1c70` a [second series](transit-repeat.json)
ran from the extracted task. Its controller generated the queue
archive from the same source, extracted it into an empty directory
and ran it as a separate process. Both builds of the three archives
matched byte for byte. The public reader ran from the extracted
review archive. All placements matched the original normalized
histories, delivery and control digests with two clean router exits
per trial. Each trial sampled both routers a combined 490 times in
steady or 586 times in renewal, including both boot events.

A second extraction of all 36 local recordings matched the first
series and the repeat, including the respective raw hashes. Across
the full pair of series all 3,024 public keys were distinct.
The original recordings remain local. The repository retains both
sets of hashes and the procedure to generate new recordings.

The 48 delays in each trial count DATA and RECEIPT only. In renewal
another 48 CHALLENGE frames have distinct transmit and receive times.
Two opposite-direction frames share the same pair of replacements
in each of the 24 rounds. The final event occurs at 26.125 seconds.
Public replay derives all session choices at the declared times.
It cannot attest to a process identity, clock, plaintext or exit.

## Combined source check before running a third series

A dry integration of `809b1222f09c5fbbad45b60a7c569b93d27beba8`
with the base draft `2733b26e4bb733c178f22fd2b24a93656c194f5d`
produced tree `51d355c692636f917245362d71e116a41d05137f`.
The first archive comparison stopped at queue.zip before any trials.
The exercise is byte-identical. Both other inventories differ only
in the ROUTE-001 selector and the corresponding checksum. The base
includes `aedf93504b4595cb2da00f88b70912e0a321f058`.
The selector SHA-256 changes from
`dfd1cac08ef59174a95d4ebd6d59a638ce1ccf695d71ce34898bb1028306b529` to
`1595be09492d0dd1afcc86df8998ee952bda223b9adbd13d93d608e797caf7ba`.
Like the Ethernet kit, the transit kit uses its checkout's selector.
Do not pin the historical selector over a newer implementation.

Keep the separate archive identities. With a single admitted first
hop in each direction, expect identical public replay of the original
two series and identical normalized results in 18 fresh combined
trials. Check all local ROUTE-009 tests against that tree as well.

## Combined results

The [combined run](transit-combined.json) retained the same exercise
and produced a queue with SHA-256
`22687ff8b9a9628ef0e4331bf04f2b5c0c2a6e27ef544419bdd9172a9474e09b`
and a reviewer with SHA-256
`c4a243d640aa4602a76cf83b407755a709afc4fb2f7563d48e4811c1124a51f0`.
That reader accepted all 36 original and repeat recordings and passed
the controls. All 18 fresh combined trials matched the normalized
results, including the delivery and controller observations.
Both source trees passed 46 ROUTE-009 tests each. This third run
measures compatibility with the base draft. Keep its 1,728 exchanges
separate from the two main series. No branches were merged.
