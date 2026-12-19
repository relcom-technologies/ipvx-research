# ROUTE-009 · Checking the specification of simultaneous events

## Original prediction

At `c01ba2ebedf1653a236cc73c29bdac23f9cc886a`, a separate assistant context
received only the nine files from exercise.zip with SHA-256
`1be7b9fd22667821068d4219bf763dd4076dfff4435d9436aba801f08b8395ae`.
It had no reference implementation, public recordings or expected
results from the project. This was an instruction boundary within
one operator's team. It does not establish independent ownership.

Before comparison the assistant wrote the [predictor](rejoin_predict.py)
with SHA-256 `54d0b37b6676a1a339d2ab1c395b28fc08a551bd557fb61c893b95833fafe48f`.
It predicted the send time, receive time, sender, receiver and kind of
every frame in each of 48 cases. The original prediction including final
LF had SHA-256
`0f35408e21c650ef211dff883e5c9db4725442b10eac76b9357fda503655538c`.

The prediction matched 85,104 sends in the six original sets without
a correction. However, the author had to assume which direction sent
the first announcement, how to order same-time exchanges, when a
responder emitted CHALLENGE and whether the two HELLOs were batched.
A correct guess is insufficient to specify a second implementation
of the queue. The original instructions remain at the revision above.

## Clarification and repeat procedure

Document the ordering in START.md for the queue builder. These choices
describe the laboratory schedule. They add no wire requirements to
the router. Keep the saved predictor unchanged, including its comments
about the original wording. Regenerate the assignment, queue and reader.
Only START.md and its checksum in exercise.zip should change. Run the
same prediction on the clarified assignment. Require byte-for-byte
agreement with the first output. Compare the predicted five fields
against every actual send in the first captures and the separate local
repetition, then check every GitHub run against the same digest.

The separate [order comparison](rejoin_order.py) supplements the
[signed replay](rejoin_review.py). It cannot verify authentication,
packet contents, receipt semantics, expiry, process restart, local
checks without sends or the physical timing of any network.

## Outcome

At `ddf787153aed7a7193dbc411ef445039a039f387` the clarified exercise had
SHA-256 `8e61bfcbe1e505021db2e79e6398793254d31e5347d0ec9456d1316c65b8f212`.
The two versions differed only in START.md and SHA256SUMS.txt.
The unmodified predictor produced the exact same output. Running
the order comparison on the original six sets and the six local
repeats checked 85,104 sends in each. All five fields matched in
every position. The queue and reviewer archives matched their
[previous digests](rejoin-single.json) byte for byte.

From the repository root, use the same directories as in the
[reproduction steps](README.md#reproduce-the-rejoin-comparison).
The following command uses only the Python standard library.
Run after verifying the signed recordings.

```sh
python3 -ISB "$lab/rejoin_order.py" "$out/task" "$out/mixed" "$out/singles"
```
