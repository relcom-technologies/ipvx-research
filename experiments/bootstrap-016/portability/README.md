# Cross-host replay of relay recovery

Three Linux x86-64 VMs under the same administration each reproduced the ten
[BOOTSTRAP-016 trials](../README.md). The [first](linux-amd64/),
[second](second-linux/) and [third](third-linux/) public collections can be
checked offline. The [initial](compared.json), [three-host](three-hosts.json)
and [four-host](four-hosts.json) comparisons contain digests, counts and
limits. They do not authenticate the environments.

## First Linux guest

On 2026-12-19 UTC a locally built Linux package used revision
`59590472719d4a7915d776280ec13bcc1326b9dd`. The guest reported Ubuntu 26.04.1 LTS,
Python 3.14.4 and SQLite 3.46.1. The first attempt to run the ordinary
repeat stopped at import. System cryptography 46.0.5 lacked
`cryptography.hazmat.primitives.hpke`. No trials ran in that attempt.

For the retry a temporary Python environment used the project's
[exact versions](../../../bcp/requirements.lock) from [these Linux
wheels](wheels.json). The system packages were unchanged.
The [first successful repeat](first-repeat.json) kept aggregates and
hashes. Its second collection cannot be independently replayed.
A subsequent [plan](plan.md) and [comparison code](../compare16.py)
at `e121c932a8e061ca641a8b67cdd81124d28e4e82` preceded a separate run retaining all
public observations.

Both successful runs used an unprivileged transient service with only
loopback, no access to the operator's home, a read-only test tree,
a private temporary directory, a 512 MiB memory limit, 0.5 CPU and
180 seconds per invocation. Binaries were built on macOS with Go 1.26.4,
`CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1` and
`go build -buildvcs=false -trimpath`. Management carried test inputs
and public results. No public data service was started. Temporary service
files were removed after the trials.

| Linux reader | SHA-256 |
| --- | --- |
| H4 | `148a5cd3eae435e726ddd819aab76b96555e0563081bdc41383fbef539885b76` |
| IXQ5 | `b4b4f389bceeb04096ed8e2acf70d215addbb9307f5db7dfee791e2bc78f8e8c` |

## Second Linux guest

On 2026-12-19 UTC a second provider supplied a separate Linux x86-64 VM.
The first management connection timed out during provisioning. No trial
ran on that attempt. Once the guest was ready, it reported Ubuntu 26.04 LTS,
Python 3.14.4 and SQLite 3.46.1. The same test package, temporary Python
environment, isolation and resource limits were used under the existing
[plan](plan.md). The service completed and removed its temporary directory.
The reviewer kept all twelve public records and checked both guest
collections together with the original using the comparison code at
`bd86a6366842ac8ed24cac4a889eff6310ff4d09`.

## Third Linux guest

On 2026-12-19 UTC a Debian 13 (trixie) x86-64 VM reported Python 3.13.5
and SQLite 3.46.1. It used the same trial sources and Go binaries as the
first two guests. The [three wheel hashes](wheels313.json) cover the
Python 3.13 build of cffi 2.1.1 and the unchanged cryptography 50.0.2
and pycparser 3.12 wheels.

The initial proposal to run setup with elevated privileges was rejected
before execution. A user-mode systemd probe could not reach the user bus.
Neither attempt ran the trials. The approved procedure used elevated
privileges only to launch a transient system service with `systemd-run`.
The service unpacked the files and ran the trials under a dynamic user.
Startup checks confirmed a non-root identity, no effective capabilities,
only loopback, at most 512 MiB of memory and at most 0.5 CPU. The service
had a 180-second limit. Its temporary directory was removed. The reviewer
retained all twelve public files and checked the four collections together.

## What matched

Each run recorded 156 events including 18 restarts. Two of 22 reservations
were abandoned before transmission. Of 20 requests, eight answers were
withheld. Four late H3 arrivals advanced only history. Each run reported
12 permitted deliveries, six under replacement keys, and ten closed
gate checks. The reviewer's separately compiled C and Go H4 readers
produced identical comparison reports on macOS.

| Collections | Profiles | Public keys | Clock challenges | Sessions | Packet IDs | Stream IDs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Original and first guest | 4 | 72 | 72 | 48 | 24 | 24 |
| Original and first two guests | 6 | 108 | 108 | 72 | 36 | 36 |
| Original and all three guests | 8 | 144 | 144 | 96 | 48 | 48 |

These are distinct values within each comparison. Each row includes the
preceding collections. No IPvX traffic passed between hosts.

A directory containing the same run twice is insufficient. The comparison
replays each file, checks the complete schedule and refuses identity reuse.
It cannot prove administration, true process termination, decryption or
traffic on any physical link. The clock model and driver still control
input order and loss. This is a repeatability check within one team.

## Reproduce from the parent directory

Use the dependencies listed in [the main instructions](../README.md#reproduce).
The reviewer builds the readers locally. Treat received directories as data.
Never run a submitted program as part of this comparison.

```sh
set -eu
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off
out=$(mktemp -d)
go build -trimpath -o "$out/fourth16" fourth16.go
go build -trimpath -o "$out/query15" ../bootstrap-015/query15.go
cc -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror manual/reader16.c $(pkg-config --cflags --libs libcrypto) -o "$out/reader16"
python3 -I -B compare16.py "$out/fourth16" portability/linux-amd64 > "$out/compared.json"
python3 -I -B compare16.py "$out/reader16" portability/linux-amd64 > "$out/compared-c.json"
cmp portability/compared.json "$out/compared.json"
cmp "$out/compared.json" "$out/compared-c.json"
python3 -I -B compare16.py "$out/fourth16" portability/linux-amd64 portability/second-linux > "$out/three.json"
python3 -I -B compare16.py "$out/reader16" portability/linux-amd64 portability/second-linux > "$out/three-c.json"
cmp portability/three-hosts.json "$out/three.json"
cmp "$out/three.json" "$out/three-c.json"
python3 -I -B compare16.py "$out/fourth16" portability/linux-amd64 portability/second-linux portability/third-linux > "$out/four.json"
python3 -I -B compare16.py "$out/reader16" portability/linux-amd64 portability/second-linux portability/third-linux > "$out/four-c.json"
cmp portability/four-hosts.json "$out/four.json"
cmp "$out/four.json" "$out/four-c.json"
```

For another run use a new directory outside the source tree. Exchange only
the twelve public JSON files after review. Keep the two readers with the
reviewer. Check additional collections in a single invocation to detect
reuse between them. The program accepts one to sixteen additional runs.

```sh
python3 -I -B run16.py "$out/new" "$out/fourth16" "$out/query15"
python3 -I -B compare16.py "$out/fourth16" portability/linux-amd64 portability/second-linux portability/third-linux "$out/new"
```
