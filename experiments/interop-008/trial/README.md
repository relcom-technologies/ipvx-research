# INTEROP-008 · Internal trial from the manufacturer's input archive

On 2026-12-19 a Codex worker wrote [a Node.js receiver](client.cjs)
using only the implementer archive. It consulted the starting instructions,
the [client contract](../client.md), [cases](../cases.json) and blank
answer form. It verified all 208 entries in the unsigned inventory.
It recorded [the first answer](client-answer.json) and [both file
digests](first.sha256) before review. No reference implementation,
comparator or completed answers were supplied to the worker.

The worker and reviewer belong to one team. This trial checks whether
the handout sufficed for that worker. It provides no independent vendor
result, network certification or IPvX 1.0 approval.

## Frozen inputs and response

| Item | Revision or SHA-256 |
| --- | --- |
| Input archive source commit | `9a5ee46441ceaf835b2780641d05ec826b991f6f` |
| `ipvx-inputs.zip` | `3d1b2820718098fde7ae49ccf68b4805d920741a4c3c7349fffea9214d642c35` |
| `cases.json` | `7ca410886cab0d5d5f2ad3ce4a6d0b2a19b0ea841e8add22729cb4d16801b3f1` |
| `client.cjs` | `c0ebab37dee2cec4165d97b2d0fc44fdf610984aaf65fa4cebe03e920727a612` |
| `client-answer.json` | `6f4aac62562b51882af5a3e49a7162bc2debfc184f58c3ea3445ad1f7739adeb` |

Use the [input exporter](../../interop-001/README.md#pack-the-exercises-for-another-team)
at the recorded commit to recreate the original archive. Later commits
change its digest. The archive is unnecessary for the replay below.

## Repeat offline

The original run used Node.js 22.20.0 on Darwin 27.2.0 arm64. The
native test uses the Node permission model and works on that release.
On the Linux runner with Node.js 22.24.0 the permission model denied
`fsync` in [the first CI attempt](https://github.com/relcom-technologies/ipvx-research/actions/runs/50490970604/job/155793311984).
The client requires a successful file sync before acknowledging a file.

Run the Linux replay from the repository root with Python 3.13 as a
non-root user with Docker access. Fetch the pinned public Node.js
22.24.0 Alpine image once before disconnecting. The test itself uses
the local image with downloads disabled.

```sh
trial=experiments/interop-008/trial/test_trial.py
docker pull "$(python3 -I -S -B "$trial" --image)"
IPVX_TRIAL_CONTAINER=1 python3 -I -S -B "$trial" -v
```

In this mode only the two input files are mounted read-only. An
unprivileged container has no external network, no capabilities, a
read-only root and a private 16 MiB temporary filesystem for the trial.
The first attempt using a writable shared directory reported mode
`0400` inside Linux and `0600` on macOS. The test now checks the link
count inside Linux and passes file data and modes in a tar stream to
the checker. The checker validates types, names, modes and sizes before
copying each file. A successful sync on temporary storage cannot
establish power-loss durability.

To repeat the original native checks on the recorded host use the
command below. The modes are explicit. Neither retries in the other mode.

```sh
python3 -I -S -B experiments/interop-008/trial/test_trial.py -v
```

The [test](test_trial.py) copies the reviewed client and cases into
an empty temporary directory. Node runs with an empty environment.
After the process exits,
the test compares its response byte for byte with the first submission,
reads the resulting files and invokes the [JSON checker](../check_client.py).
These controls suit this fixed local program. They do not isolate
untrusted external code. For external submissions accept only JSON.

## Observed results

The replay reproduced the original 66,432 bytes. The checker matched
all 32 histories and 456 steps. The test read 15 regular files with
309,982 bytes in total. Each had one link and mode `0400`. Every
length, SHA-256 and supplied byte range matched. All 17 stopped cases
left no file in the output directory.

In case 30 the client had already acknowledged a verified file when
the alternate path supplied a conflicting duplicate. The program
discarded its private copy and returned `STOP` for that record and the
next. The earlier acknowledgement remains in the history. This does
not demonstrate withdrawal of content already shown by an application.

In a second disposable replay, the disk checks detected an extra file,
an additional hard link, write permission and a one-byte change with
the original length. The answer JSON stayed identical. These checks
observe the final local state. They do not measure crash recovery,
concurrent local tampering, network delivery or peer authentication.
