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

## Planned mixed-language check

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
