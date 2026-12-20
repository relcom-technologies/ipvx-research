# IPvX ROUTE-009 · Offline transit tools

Use the exercise first. Freeze the implementation before opening
the queue. Keep each package in a distinct directory. In each root
verify `SHA256SUMS.txt` against the extracted files and check the
archive hash against the published value. Use Python 3.13 in a
local environment with the packages listed in `bcp/requirements.lock`.
Prepare dependencies in advance. No network service, devices or
privileges are needed for a run. Keep the software and inputs local.
This exercise grants no licence, registry entry or operator admission.

## queue.zip

Follow the controller contract in the exercise's START.md. Connect
your controller to the queue's standard streams. For each of
`steady` and `renew`, pass the mode and a new recording path.

```sh
python3 -IB experiments/route-009/transit_queue.py renew renew.json
```

The queue checks the declared readiness and probe lists, exact
endpoint plaintext and dispositions. Save its final delivery and
evidence hashes locally. Observe the router processes separately.
The queue consumes data and never starts a supplier executable.

## review.zip

Use a trusted copy of this reader with a regular file as data.
Never execute or import a submitted program. Use a separate input
directory containing only the recording files. The example assumes
a sibling directory named `recordings`.

```sh
python3 -IB experiments/route-009/transit_review.py steady ../recordings/steady.json
python3 -IB experiments/route-009/transit_review.py renew ../recordings/renew.json
```

Require exit zero and compare each evidence hash with the one from
the queue. The reader checks the public roster, signed frames, times
and order, then compares the normalized trace with transit-first.json.
Independent fresh runs produce distinct raw hashes. For renewal,
`changed_data` and `changed_receipt` must each be 24. For steady,
both must be zero. Count each delayed leg once across both outer
links. The central session must remain unchanged in both modes.

For archived project series with 18 recordings and measured.json
per directory, run the commands below. The first requires the
published raw hashes. The repeat accepts fresh keys and checks its
own raw hashes against the accompanying summary. Each invocation
also checks twelve altered copies in memory.

```sh
python3 -IB experiments/route-009/transit_verify.py first ../recordings/first
python3 -IB experiments/route-009/transit_verify.py repeat ../recordings/repeat
```

Timing and placement labels are fixture observations. The recordings
cannot authenticate a real deployment, operator, hardware, process
exit, readiness state or decrypted delivery. Public replay checks
the encrypted packets up to the request for a private key.
