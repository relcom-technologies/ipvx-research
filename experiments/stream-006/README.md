# STREAM-006 · Two-path opening for arbitrary files

The [IXO3 proposal](opening.md) describes the wire layout and acceptance
rules. The [public example](example.json) can be checked with no network
access. The [Go verifier](opening.go) consumes the standalone binary
format. The [Python adapter](exchange.py) verifies the enclosing BCP
exchange and the [codec](opening.py) checks the plaintext pair.

## Measured scope

The [plan](plan.md) was fixed at `cda5115b8f83affd78d781bf6095e6999bdeec41`.
The first run at `e31eeb727fd5bab751c4a713eddf1eaad8c1ba2d` completed both
directions. The [two aggregate rows](results.jsonl) omit ephemeral key
material and the raw BCP packets. Fresh keys change those packets on
each run. The same setup, object digests and outcome counts should recur.

| Source → receiver | Object bytes | BCP frames | Local ACKs | Invalid pairs rejected by each checker |
| --- | ---: | ---: | ---: | ---: |
| 1 → 2 | 40,961 | 320 | 5 | 12 |
| 2 → 1 | 10,241 | 320 | 2 | 12 |

Each setup used 52 neighbour sessions, 136 route advertisements and
28 opening frames on in-memory links. Python delivered and authenticated
the BCP packets. The Go and Python checkers agreed on the metadata and
rejected all 24 modified pairs. The file receiver used the accepted
metadata. It verified both files after reopening and rejected both
changed tails before the final ACK. A separate test checks that even a
BCP-delivered second request with a reused key gets no phase 2 receipt.

Run from this directory with the repository's [Python dependencies](../../bcp/requirements.lock)
and Go 1.26. The tests use no network devices.

```sh
export GOTOOLCHAIN=local GOPROXY=off GOWORK=off
go test -count=1 opening.go opening_test.go
go vet opening.go opening_test.go
python3 -B -m unittest -v
python3 -I -B exercise.py | cmp - results.jsonl
```

All components shared a team and the BCP exchange ran under a synthetic
clock. The object bytes entered the receiver locally. Connecting the
opening to data transport, enforcing live grants and withdrawal, and
reproducing the result with independently developed devices remain open.
