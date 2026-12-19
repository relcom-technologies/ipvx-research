# IPvX ROUTE-009 public router review

Keep this archive away from the implementer until their first revision is
recorded. It contains project Python code and the stored reference results.
It never imports a submission or launches third-party code. The implementer
runs their own controller in their environment. The reviewer receives a
single JSON file per trial as data. Use a separate working directory and
a trusted copy of this archive. Verify its SHA256SUMS.txt before use.
The inventory checks local integrity, without attesting authorship. This
research exercise grants no additional licence.

## Environment

Use Python 3.13 with the pinned BCP dependencies. Installation is separate
from the offline experiment. Use a local wheel directory and pip's
`--no-index --find-links` options if necessary.

```sh
python3.13 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r bcp/requirements.lock
```

## Controller side

Run from the root of this archive. The controller starts the following
queue once for each assignment and schedule. It handles the standard
input and output protocol in the separate implementation task. The
queue sends the first line. Only the controller manages its own routers.
The last argument is a new file, written only after successful checks.

```sh
python3 -I -B experiments/route-009/router_port.py run cross pair trial.json
```

Use a fresh identity and directory for each trial, retaining only the
local test identity and checkpoint **within** a trial across restart.
Repeat the five schedules `single`, `passive`, `cross`, `answer`, `both`
for each assignment `node7`, `node13`, `pair`. Name the files `node7-single.json`, `node7-passive.json`, etc. using
`<assignment>-<schedule>.json` in a new directory. Store the initial source
revision, build configuration, OS exit observations and all first results,
including failed attempts, separately. Never send local key storage.

## Data-only review

From a clean reviewer copy, choose the expected schedule and assignment
yourself. Supply the received evidence as the last argument. Do not run
a program from the contributor. No participant process or network is
required for review.

```sh
python3 -I -B experiments/route-009/router_port.py review cross pair trial.json
```

Expect exit 0 and a single JSON object matching the controller's final
result, including the SHA-256 of the entire file. Exit 1 means the run
or review failed. In this result `restored` lists the assigned nodes whose
modeled second boot was followed by two DATA and two RECEIPT transmissions.
An actual OS exit needs a separate controller record.

For the complete set give the following command a directory containing
exactly the 15 files. It reviews each file against the assignment and
schedule from its expected name. It also checks that all 1,260 public keys
are distinct across all trials, including both roles and the queue nodes.
This checks reuse. It cannot establish the quality of key generation. Expect
`keys` equal to 1260 and `trials` keyed by `assignment/schedule`. Match
each evidence digest to the corresponding original result.

```sh
python3 -I -B experiments/route-009/router_port.py series evidence
```

Preserve the original evidence before any re-run. File format is compact ASCII
JSON with sorted object keys, no whitespace except the final LF and a
4 MiB limit. `roster` holds public key pairs, `frames` holds full frames
in transmission order, and `events` holds local histories in numeric node
order. `controls` holds the assigned routers' observations as
`[node, us, operation, peer, ready, sorted_probe_list]` in queue order.

The reviewer replays public frame and event checks and builds a new
all-Python control with fresh keys. The normalized trace and readiness
digests must also match the reference fixture. The reviewer's traffic
is local. Its control run does not re-create the original private keys.
The file does not establish who produced the observations, a physical
process exit, the internal validation performed by another implementation,
or an independent deployment. The queue checks plaintext at live endpoints.
Public replay can check recorded delivery metadata and frame integrity
but cannot recover the original endpoint plaintext.
