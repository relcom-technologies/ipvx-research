# ROUTE-009 · Forwarding during session renewal

Supply routers 7 and 13 on the path 1–3–4–7–13–19–22–2. The offline
queue supplies the other six participants. Use all 42 registrations
to derive the checkpoint. Follow `PORT.md` and `NOTES.md` for the
registry, clock, wire checks and JSON lines. The trial schedule,
greeting and completion message below replace those in `PORT.md`.

## Run both trials

Freeze your source revision, build instructions and environment before
opening the queue package. Extract each package separately and check
its `SHA256SUMS.txt`. Use Python 3.13 with the pinned BCP dependencies.
Keep the trials offline. For each mode, start two separate router
processes with fresh directories and fresh test keys. Keep each process
alive throughout its trial. Give routers only their own private material,
the public configuration and events as they arrive. Keep mode names
and future events out of router inputs.

From the queue package root, have your controller start each command
in turn with a new output file. Connect its pipes as in `PORT.md`.

```sh
python3 -I -B experiments/route-009/transit_queue.py steady steady.json
python3 -I -B experiments/route-009/transit_queue.py renew renew.json
```

Check the greeting for schema `IPvX/ROUTE-009/transit/1`, nodes
`[7,13]` and the profile from `registry.json`. Register both public
key pairs together, then check the roster. Process events in input
order, including ties. Allow 120 seconds of wall time per trial.

- Expect one `boot` per router at zero, 7 first. The only `hello`
  timer asks 7 to probe 13 at 100000 microseconds. All other events
  are `rx`. There is no `halt`, restart or autonomous timer. All
  event times fall within 27 seconds of model time.
- Use the five reply fields in `PORT.md`. Report post-event state.
  Router 7 reports `Probes` as `[13]` until it installs that session.
  All other probe lists are empty. Both `Disposition` and `Code`
  stay empty on these schedules.
- Both modes delay traffic on 7–13 in both directions, alternating
  DATA and RECEIPT. In `renew`, neighbours 4 and 19 also initiate
  replacements once per second. Keep forwarding on the installed
  sessions and stay ready while awaiting CONFIRM. On each replacement
  send the short ROUTE immediately with sequence 1. Preserve the
  central session and both of its sequence counters.

## Preserve and check the results

The final object contains `done` set to true, `mode`, `frames`,
`exchanges`, `delivery` and `evidence`. Each Ethernet transmission
counts as one frame. A request and its receipt form one exchange.
Check the mode and verify `evidence` against SHA-256 of the exact
recording including its final LF. Send no reply. Require EOF, queue
exit zero and both routers ready and idle at clean exit.
Keep local exit observations and first
outcomes, including failures. Give the reviewer only the two unchanged
recordings and their digests.

From the separate review package root, use the saved files as data.
Adjust their paths as needed.

```sh
python3 -I -B experiments/route-009/transit_review.py steady steady.json
python3 -I -B experiments/route-009/transit_review.py renew renew.json
```

The reader compares the normalized trace with the first published
trace for that mode. Check its evidence hash against the saved one. The
live endpoints check decrypted requests and receipts. Their `delivery`
digests should agree across modes. Public replay checks signed frames,
timing, session choices and unchanged encrypted content. It cannot
confirm plaintext, internal readiness or process exits.
