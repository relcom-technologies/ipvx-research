# ROUTE-009 · Returning a router to service

Implement four two-port routers and a local controller as in
`PATHS.md`. This exercise continues after block 7. The stopped
router starts again with its original identity. Its neighbours
remain running. Use the registry, wire rules and JSON lines in
`PORT.md` and `NOTES.md`. The instructions below replace the trial
matrix, greeting schema, restriction on restarting and final
message in `PATHS.md`.

## Run the offline queue

Freeze your source revision, build and environment first. Follow
the package and process setup in `PATHS.md`. From the queue package
root, have your controller start the queue once per case.

```sh
python3 -IB experiments/route-009/rejoin_queue.py PRIMARY BACKUP MODE TIMING NEW_RECORDING
```

For each primary index `i` from 0 through 5, use backup index `j`
equal to `i`, then `(i+1) mod 6`. For each pair run `data` then
`receipt`. For each mode run `early` then `late`. Use a new file
and fresh isolated directories for each case. A supplier uses one
build in all four positions for 48 cases. The project's mixed
comparison uses the three rotations described in `PATHS.md`.

Check schema `IPvX/ROUTE-009/rejoin/1` and the same ordered `nodes`
and `profile` as in `PATHS.md`. Register the four public pairs
together once. Retain the roster and checkpoint throughout the
case. Give routers no schedule, mode, timing label or advance
notice of a stop.

## Restart one child

Follow the schedule through block 7, including the controller's
`stop` procedure at 2250000 microseconds. Confirm SIGKILL and reap
the specified child before acknowledging the stop. Preserve its
directory. All times below are microseconds on the original clock.

- At 5250002 the origin sends block 8 on the backup.
- At 5375000 the queue sends a second `boot` for the stopped node
  only. Launch a new process of the same build in that node's
  existing directory. Verify the new process ID and require the
  saved keys to match the original public pair and the saved
  checkpoint to match the roster. Fail on missing or inconsistent
  storage. Start with empty sessions, sequence state, attempts and
  routes. Return only the regular boot reply. Both peers need probes.
- At 5775000 the queue sends two `hello` events in ascending peer
  order. At 5775100 it delivers both CHALLENGEs in the same order.
  Complete each peer's exchange before the next CHALLENGE. Send
  CONFIRM, then verify the peer's signed one-node ROUTE on the new
  session with sequence 1 and a two-second lifetime. Consume each
  short return locally. Keep `Ready` false until both provisional
  links have received valid returns. Report both peers in `Probes`
  through the first CONFIRM. After the first short return report
  only the other peer. After the second report an empty list.

## Follow traffic after recovery

The origin of the main object uses the experimental FreshReturn selector.
Routers continue applying the same forwarding rules. The queue
supplies all timers, incoming frames and route announcements.

- At 5875000 block 9 travels on the backup.
- At 6000000 in `early` or 6750000 in `late`, fresh full
  announcements traverse the primary in both directions.
- At 6125000 block 10 uses the primary in `early` and the backup
  in `late`. At 6500001 each endpoint checks primary availability
  locally without sending a frame.
- At 6875000 block 11 travels on the primary. At 7000000 the
  opposite endpoint sends its block 1 on the primary.

## Preserve the evidence

The final object has exactly ten fields, `done`, `mode`, `timing`,
`frames`, `exchanges`, `duplicates`, `size`, `content`, `evidence`
and `available`. Require `done` to be true and check the mode and
timing. The main object has 12 blocks of 208 bytes. Its byte count
and SHA-256 are `size` and `content`. The two reverse blocks are
separate. The boolean
`available` reports whether the primary was available at 6500001.
Check `evidence` against SHA-256 of the exact recording including
the final LF.
Send no reply. Require EOF, queue exit zero and clean exits from
all four live routers while ready and idle.

Keep first outcomes, failures and local process observations as in
`PATHS.md`. Give the reviewer only unchanged recordings and their
digests. Name the files `PRIMARY-BACKUP-MODE-TIMING.json` in a
separate directory with exactly 48 files. Keep checksums elsewhere.
From the separate review package root check one file and the series.

```sh
python3 -IB experiments/route-009/rejoin_review.py FILE
python3 -IB experiments/route-009/rejoin_series.py supplier ../records
```

Public replay checks signed frames, session changes, paths actually
used and unchanged encrypted bytes. Process replacement and storage
checks are local observations. Only the endpoints observe plaintext,
application writes and the unsent route choice.
