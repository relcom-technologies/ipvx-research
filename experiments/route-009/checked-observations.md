# Signed replay on Linux and a specification-only reader

## First Linux comparison on 2026-12-19

At `fdabb2fc2b63a61930e71c979e9f4e17a818cdca` the first
[Linux job](https://github.com/relcom-technologies/ipvx-research/actions/runs/50513033658/job/155861337189)
reproduced both archive pairs, matched all 4,040 rows of the earlier
task and passed the Python controls. Go vet stopped before the signed
replay with `checkedPort redeclared in this block`. The output from
the local macOS comparison remains valid for that platform. There was
no signed Go answer from this Linux job.

The test type shared its name with a function in
`../interop-001/goreceiver/lab_linux.go`. That file is absent from
the macOS build. Rename only the test type to `nineEvidencePort`.
The prediction is that Linux and macOS will now compile the same
replay logic and leave both task digests and every answer unchanged.
Check Linux amd64 and arm64 explicitly before repeating the Linux job.
Do not change the acceptance criteria or the earlier observations.

Go vet and test binary builds for Linux amd64 and arm64 completed
after the rename. On macOS ARM64 the new Go binary reproduced all
3,989 rows and the same answer digest. Cross-compilation alone does
not establish execution on either Linux target.

The [separate interoperability job](https://github.com/relcom-technologies/ipvx-research/actions/runs/50513033658/job/155861337206)
was cancelled. GitHub recorded that the job exceeded its five-minute
limit. The previous run took four minutes and 46 seconds. The hypothesis
is that the growing combined test suite needs more wall-clock margin.
Allow ten minutes for this single job. Keep every command, protocol
timer, assertion and success condition unchanged.

## Additional task-only comparison

Another project assistant received the signed task directory and the
expected exercise identifier in a fresh context. It had instructions
to use only the task files and Node.js built-ins, without project code,
another implementation or an answer key. This was procedural separation
under the same operator. It reported two ambiguities before comparison.

1. For the signed task, START.md specifies the identifier and container
   layout. The earlier links.md supplies the inner event and answer
   format and the port transitions. The older two-file hash in links.md
   is inapplicable to this task.
2. The probe mask reports port eligibility. An obligation restricts the
   next permitted send separately. In 212 observed rows an owed output
   coexists with a nonzero probe mask.

The [first source](checked_supplier.mjs) has SHA-256
`412e5c3140382418dc7f24abe628519adef29dacd45132804b0fbb6b4a4ec02b`.
On macOS ARM64 with Node 22.20.0 and OpenSSL 3.5.2, its
[first run](checked-supplier.json) matched all 3,989 rows and counted
10,113 signature verifications, including 4,948 ROUTE suffixes.
There were no changes before comparison. The input pins one exercise
and profile. The JS example is an offline comparison for this
schedule only. No external supplier has participated.

For the 36 superseded replies, 18 were CHALLENGE and 18 were CONFIRM.
At the affected port, 12 had a pending attempt and no installed session,
six had both, and 18 already had an installed session and no pending
attempt. For the 26 session mismatches, 14 had another installed session
and 12 had none. The complete post-event state matched the preceding
state on all 62 refusals. The event, direction and timing come from
verified reports. The before and after snapshots are reconstructed.
These counts do not estimate the frequency of failures on other links.
