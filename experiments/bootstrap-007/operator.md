# BOOTSTRAP-007 · Local operator kit

This kit is for a disposable Unix lab. It includes a reference assembler,
its local device and witness commands, public tests and ten public
transcripts. If you are submitting an implementation from the manual,
record your first answers **before** reading this kit.

Verify the unsigned inventory at the archive root and compare the ZIP
digest with a separately received value. Use a copy on a trusted local
filesystem. Keep existing devices, real credentials and running services
outside this exercise. Dependencies are an installed Go 1.26 toolchain
and Python 3.13 with its standard library. No module downloads or Git
checkout are needed. From the extracted root run

```sh
set -eu
sha256sum -c SHA256SUMS.txt
cd experiments/bootstrap-007
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off CGO_ENABLED=0
work=$(mktemp -d)
go test -count=1 .
go build -trimpath -buildvcs=false -o "$work/founding" .
python3 -I -S -B portable7.py "$work/founding"
```

On macOS use `shasum -a 256 -c SHA256SUMS.txt` for the inventory.
This replay verifies the stored sets. A new synthetic rehearsal with
fresh keys in temporary directories is optional.

```sh
python3 -I -S -B rehearse.py "$work/founding" "$work/new" > "$work/actions.json"
```

That helper models every role on one computer. To separate them, use
the same tool on each host and exchange only the files specified by
[the protocol](profile.md). Read the
[byte layout](manual.md) alongside it.
The private directory remains at its creator. Never send `seed.bin`
or `bound.bin` to the coordinator. Do not recover a failed binding by
editing files. Start over with new keys and approve the new roster.

### Example of one role

At device 1 for the exercise withdrawing direction 1 to 2, starting
in an empty working directory with a local copy of the binary, run

```sh
set -eC
./founding init device 1 1 device-1 </dev/null > device-1.pub
```

Publish only `device-1.pub`. After local verification of all roles,
the network number, registry and source, use the three locally agreed
lowercase hex values NETWORK, REGISTRY and APPROVED. The digest must
come from your own approved records.

```sh
./founding roster "$NETWORK" "$REGISTRY" < roster.bin > local.bin
./founding bind device-1 "$APPROVED" < local.bin
./founding enroll device-1 < challenge-1.bin > reply-1.bin
```

For witness 4, in a different empty working directory on that
participant's machine, the corresponding operations are

```sh
set -eC
./founding init witness 4 1 witness-4 </dev/null > witness-4.pub
# Exchange public records and approve the same roster independently.
./founding roster "$NETWORK" "$REGISTRY" < roster.bin > local.bin
./founding bind witness-4 "$APPROVED" < local.bin
./founding attest witness-4 < enroll.bin > vote-4.bin
```

The coordinator generates challenges with `./founding questions < local.bin`.
Split the 332 bytes at 83-byte boundaries. After enrollment, collect
the public votes. For slots 1, 3 and 4 and source 1, use

```sh
set -eC
cat vote-1.bin vote-3.bin vote-4.bin > votes.bin
cat local.bin enroll.bin votes.bin | ./founding assemble 1 > boot.pcap
cat local.bin boot.pcap | ./founding check 1 "$APPROVED"
```

The coordinator has received no signing secrets. That fact alone
establishes neither trust in the initial roster nor independent control
of the participating machines. The two test heights are signed together.
Deployment, finality, admission to any network, licensing and release
approval are separate matters.
