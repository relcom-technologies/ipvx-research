# Go reader for INTEROP-001

A second local language implementation of the public
[91-case input format](../README.md). This is an experimental reader built by
the same contributor who developed the Python code, with access to both
the existing implementation and public vectors. It provides language
coverage only. It cannot supply an independent team or a certification.

## Reproduce

Use Go 1.26 and Python 3.13 for the input exporter and comparator.
Run these commands from this directory. Choose an empty output directory.
The reader imports the sibling NAME-001 module by a local relative path.
No remote modules, Python interpreter or answer file are used by the binary.

```sh
set -eC
out=$(mktemp -d)
export GOTOOLCHAIN=local GOPROXY=off
python3 -I -S -B ../kit.py export "$out/request.json"
export IPVX_REQUEST="$out/request.json"
go vet ./...
go test -count=1 -v ./...
go build -trimpath -o "$out/read" .
"$out/read" < "$IPVX_REQUEST" > "$out/answer.json"
python3 -I -S -B ../kit.py check "$out/answer.json"
```

The program reads at most 1,000,001 bytes from stdin and rejects documents
over 1,000,000 bytes. It checks the complete published request digest before
decoding the public test keys and synthetic attestations. No other document
can select a trusted key or configuration. This restriction is specific to
the test kit. The frame parser handles malformed data inside this envelope.
The binary emits only decisions and name records. The comparator runs separately.

- [wire.go](wire.go) parses all seven BCP types and the Ethernet envelope
  with fixed bounds and full-width node IDs.
- [fixture.go](fixture.go) prepares a fresh packet snapshot C and latest
  snapshot L for each trial. The input supplies preverified finality flags,
  ancestry, pending handshake state and already established link sessions.
- [auth.go](auth.go) checks the addresses, handshake, per-hop and source
  signatures, route suffixes, sequence floor, trusted clock and checkpoint.
- [policy.go](policy.go) checks node status, key epochs, both directed
  consents, permitted transit edges and connection limits at C and L.
- [payload.go](payload.go) uses the Go standard library's X25519,
  HKDF-SHA256 and ChaCha20-Poly1305 HPKE suite only at the destination.
  The handler checks request hashes, deduplication conflicts and the
  receipt or error against the synthetic outbox.
- [NAME-001](../../name-001/README.md) supplies the existing Go name reader.

The 51 BCP decisions and 40 name decisions matched the comparator in the
local run. The first truncation test also tried cutting malformed inputs.
Removing the last byte of case 5 restores the exact valid case 43.
A separate regression checks both outcomes. For the 14 valid BCP frames
the tests reject 11,924 proper prefixes with adjusted length where possible
and 11,924 single-byte changes (toggle bit zero of each byte in turn).
Other tests cover a fresh HPKE ciphertext and new signatures, renewed
request hashes, sequence replay, forbidden policy changes and receipt binding.

This fixture adapter has no durable journal, real finality verification,
interface, dynamic session admission, timer loop or multi-packet replay
store. Its one-frame decisions assume the advertised pending entries are
fresh and only the documented initial receipt phases exist. Do not bind
this test reader to a network, or use these public keys outside the lab.

## Mixed-language test plan

Use new DATA followed by a COMPLETED receipt, each over two hops.
The public fixture supplies link sessions, clocks, addresses, roles, keys
and the 1 → 3 → 2 path with its reverse. Use one fresh transaction per
trial. Swap the Go and Python endpoints and try each language at the relay.
Use payload sizes 1, 128 and 568 bytes for each placement, giving 12 trials.
The last size fills the 1,500-byte BCP budget for three path entries.
Expect exactly four Ethernet frames per trial with the two immutable parts
preserved across their respective hops, unique packet IDs, and a completed
result equal to the original plaintext's SHA-256. Retain the public test
transcript and repeat the decisions from it without live network access.
These trials use process pipes under one administrator.

## Measured exchange

The [recorded run](exchange.json) used revision
`242a5e1cbc0e1d6e9a15de215422b72b6d68fa56`, Go 1.26.4 and the locked
[Python requirements](../../../bcp/requirements.lock). The first build
failed because the fixture type name collided with the standard context
package. Renaming the type resolved it before the run.

| DATA sender | Relay for both legs | DATA receiver | Completed sizes in bytes |
| --- | --- | --- | --- |
| Go | Go | Python | 1, 128, 568 |
| Go | Python | Python | 1, 128, 568 |
| Python | Go | Go | 1, 128, 568 |
| Python | Python | Go | 1, 128, 568 |

All 12 senders received the expected COMPLETED result. The trace contains
2,788 application bytes in 12 requests and 12 separate encrypted replies.
Each of these 24 packets has two recorded Ethernet envelopes. The 48 frames
total 55,064 bytes including Ethernet headers, excluding FCS and process
framing. The largest measured frame was 1,514 bytes. SHA-256 of the trace
is `99a8253ff3d7b432e1bc1c39bee441808953f314e47d7e26f223598f04eba358`.

The actors generate fresh random application bytes, message and packet IDs
and HPKE material for each trial. The local Go controller copies frames
between roles as hexadecimal lines over process pipes when crossing the
language boundary. Roles written in the same language may share a process.
One process may hold several public test secrets. The same fixture sessions
start from zero in each trial and each direction on a link is used once.
The application requests no external action beyond returning the digest.

Each row contains the sender and relay language labels, request size, SHA-256
of the request plaintext and four hexadecimal Ethernet frames in travel
order. Language labels describe the harness and are not signed attribution.
Both readers validate the two legs and compare the completed receipt with
the request. Tests also reject an otherwise valid receipt from another
trial, a reused transaction, altered hop signatures and a false digest.
These results leave independent authorship, live links, concurrent replay
protection, deployment trust and real operators open.

With the earlier shell variables and the locked Python packages installed,
replay the committed trace and run another 12 trials into fresh output.
The Go test checks the recorded trace by default. The `exchange` build
tag adds the Python subprocess and new transactions. Only test binaries
include the fixture signing helpers.

```sh
python3 -B -m unittest -v test_exchange
python3 -I -B exchange.py replay exchange.json
go vet -tags exchange ./...
IPVX_OUTPUT="$out/trace.json" go test -tags exchange -count=1 -v ./...
python3 -I -B exchange.py replay "$out/trace.json"
```

## Linux portability

The same revision and Go 1.26.4 built three static Linux readers on
macOS arm64 with the following command.

```sh
for arch in arm64 amd64 riscv64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$out/read-$arch" .
done
```

| Target | Binary bytes | Execution on Linux arm64 | Public input |
| --- | ---: | --- | ---: |
| arm64 | 3,752,980 | Directly inside Docker Desktop's Linux VM | 91/91 |
| amd64 | 4,058,299 | qemu-x86_64 10.0.0 | 91/91 |
| riscv64 | 3,825,253 | qemu-riscv64 10.0.0 | 91/91 |

The first direct amd64 and riscv64 launches returned an executable
format error. A second isolated image used the same Alpine base as
[STACK-002](../../stack-002/ethernet.Dockerfile), with the two QEMU
packages installed in the image. No handler was installed on the host.
The three readers then ran with a read-only filesystem, unprivileged user,
no Linux capabilities, no host mounts, no network, one CPU, at most
32 processes and a 192 MiB memory limit. To repeat on a Linux arm64
system with both user-mode emulators already installed, use the exported
input from above.

```sh
"$out/read-arm64" < "$IPVX_REQUEST" > "$out/arm64.json"
qemu-x86_64 "$out/read-amd64" < "$IPVX_REQUEST" > "$out/amd64.json"
qemu-riscv64 "$out/read-riscv64" < "$IPVX_REQUEST" > "$out/riscv64.json"
for arch in arm64 amd64 riscv64; do
  python3 -I -S -B ../kit.py check "$out/$arch.json"
  cmp "$out/answer.json" "$out/$arch.json"
done
```

Each answer was byte-identical to the local macOS arm64 output, SHA-256
`7d9f3512ecc519150b698945161c8ffebb4358d41c6c6dc522ec4e74266a2e00`.
The race-enabled mixed tests also passed on the development host.
These results concern the one-frame reader. They provide no measurement
of real routers, instruction timing, embedded memory use or mixed
traffic between physical architectures.

## Separate Ethernet experiment

[STACK-005](../../stack-005/README.md) uses the explicit `stacklab`
build tag on Linux. That laboratory executable accepts only inherited
test ports in a restricted container. It generates fresh in-memory
device keys and verifies local issuer updates and name proofs. It
shares the binary decoder, authentication and policy checks with this
reader. The default executable continues to accept only the fixed
INTEROP-001 input. Neither executable is a production service.

In the Go `stacklab` stream sender, a completed request leaves the
eight-slot send window. Its original binding and result digest remain
in memory for this stream, at most 7,813 entries for 1,000,000 bytes.
The [late completion test](lab_late_test.go) checks the active policy
and replay window even for an already completed request. A fresh
authenticated duplicate is counted separately and cannot advance the
stream. The fixed peer and request history live only in this process.
See [COMPACT-004](../../compact-004/README.md#follow-up-correction-for-late-completions)
for the pre-change observations and the separate follow-up test.
