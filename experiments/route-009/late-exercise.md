# ROUTE-009 additional exercise for delayed replies

Read START.md and NOTES.md. This separate exercise uses the same fixed
public registry, BCP wire format, participant processes, timer rules and
regular event and reply fields. Use assignment `pair` only. It is enough
to implement both roles in one language. Keep the queue separate until
your first source and build instructions are frozen. No project service,
vendor account or previous measurement is required.

## Running one placement

After freezing, use the separate trusted queue. Your controller starts
a new queue for each case. Each controller must bootstrap both routers
with fresh test keys in distinct processes. Keep process state private
and preserve exit observations separately, as in START.md.

```sh
python3 -I -B experiments/route-009/late_queue.py run single-confirm-pending pair /absolute/path/single-confirm-pending.json
```

Form the schedule name `MODE-REPLY-PHASE` using every combination of
the following values. This gives 18 trials in a placement. In a new
folder use the exact schedule name followed by `.json` for each output.
Do not place other files there. Keep all first outcomes including errors.
Only the controller and queue receive the schedule. Never give it or
expected answers to either router.

| Field | Values |
| --- | --- |
| MODE | single, passive, cross |
| REPLY | challenge, confirm |
| PHASE | pending, installed, forwarding |

The first queue message and regular exchange follow START.md. The final
message in **this exercise** contains exactly `done` (true), `mode`
(MODE only), `schedule` (full name), `nodes` ([7,13]), `restored`
(sorted assignment members scheduled for restart) and `evidence` (SHA-256
of the exact saved file including LF). Require the correct schedule,
assignment, matching local process replacement records, file digest,
EOF and clean exits. Here done means the queue completed. A separate
review determines conformance. Supply only the local data files for
review, never keys, process state or executables.

## Ordering

After restart one signed reply between nodes 7 and 13 arrives once with
a delay. The loss of that reply in the earlier exercise is disabled.
Ordinary inter-node delivery takes 100 simulated microseconds. The
first HELLO leaves at 20,500,500 and the next at 23,700,500. Node 7
initiates in single and cross. Node 13 initiates in passive.

| Phase | Delivery in model microseconds |
| --- | ---: |
| pending, CHALLENGE | 23,700,650 |
| pending, CONFIRM | 23,700,750 |
| installed, either reply | 23,700,950 |
| forwarding, either reply | 25,410,000 |

Use the same general rule at every time. Check ingress identity and
message authentication before reporting a superseded reply. A genuine
older answer outside the current slot consumes one control credit.
Return `Disposition` equal to `superseded`, empty `Code`, no frames and
unchanged readiness and probe set. Leave the newer attempt, current
session, sequence numbers and routes intact. An invalid signature
remains an authentication error. A late reply cannot install a session
or release a provisional link. A current reply still requires every
ordinary check before installation.
