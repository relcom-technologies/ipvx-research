# ROUTE-009 port v1 offline implementation

The [first version](https://github.com/relcom-technologies/ipvx-research/tree/8bea01ec56e38d25692b5c49406bb5c2b7d710e5/experiments/route-009/router-js)
was written by an agent of the operator using the five supplied input files.
After recording the [initial measurements](../author-results.json), the
project compared boundary conditions to its queue and added checks for
inclusive deadlines, direct replies and exact route lifetimes. Its authorship does not establish vendor independence.
It covers assigned transit nodes 7 and 13, the fixed registry, and HELLO,
CHALLENGE, CONFIRM, ROUTE, DATA and RECEIPT. No endpoint processing is included.

## Local checks and environment

The source uses Node.js built-ins directly. No build or package installation
is needed. The first local checks used Node.js 22.20.0 on Darwin arm64,
V8 12.4.254.21-node.33 and OpenSSL 3.5.2. Run from this directory.

```sh
node check.mjs /absolute/path/to/unpacked/exercise
```

The check uses the sample only for the public checkpoint calculation.
It checks the five-second deadline at equality and one microsecond later,
the first observed ordinary route at sequence two and the scope and lifetime
of a direct reply. It starts both workers with fresh test keys, supplies signed fixtures and
checks the handshake, rate limit, announcement, bidirectional opaque transit,
forced stop, same-key restart, stale input, crossing, hold, retry and clean
shutdown. Its generated opaque bytes exercise transit validation only.
It never starts the reviewer's queue.

## Trial command

After freezing the source, activate the supplied Python environment so
python3 is on PATH. Use absolute paths and an unused trial file name.

```sh
node run.mjs TASK_DIRECTORY TRUSTED_QUEUE_SCRIPT MODE LAYOUT NEW_TRIAL_JSON
```

MODE selects single, passive, cross, answer or both. LAYOUT selects node7,
node13 or pair. The queue runs with Python isolation and bytecode disabled.
The controller creates private router directories beside the trial file,
keeps only keys and checkpoint for restart and removes that storage on exit.
Its stdout contains the confirmed final JSON object on success. Its stderr
contains the local counts of confirmed stops, restarts and clean final exits.
Nonzero exit means the trial failed. Preserve the first outcome.

The controller treats final frames and events as integer counts. The router
maps IPX to the registry owner bytes, uses the queue's timer events and tracks
the five-second pending lifetime in model time. A restarted router retains
no former session IDs. It classifies a signed ROUTE on a mismatched session
during empty or provisional recovery as AUTH_FAILED.
