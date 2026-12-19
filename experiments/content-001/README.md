# CONTENT-001 · A page requested by name over two private links

## Question and procedure before measurement

Can reader B fetch the exact [static page](page.html) from A by the
name `one.lab` via relay S? What happens when S receives a conflicting
registry update after one chunk? Use the [STACK-013](../stack-013/README.md)
isolated local Linux environment, public D2 keys, single operator, synthetic
time, kernel counters, packet taps, C decoder and separate decision workers.
Keep A, S, B and their source in the same Python child. No live registry,
physical network, remote host or external service. No change to BCP formats.

* The UTF-8 test document is 4,788 bytes. Its SHA-256 is
  `19fa8e0887596976fd5aa94216171aa2a42754756fe85a5f309352ab1dad3ed8`.
  It contains inline CSS and no scripts or linked resources.
* For each port worker (Python, then Go), run **cut first**, then **page**
  with fresh state. Require the eight STACK-013 setup frames and A's
  reverse route via S to B. B resolves the name from its signed local
  snapshot. Send a STREAM-001 datagram with a fresh nonzero 16-byte ID
  and literal body `one.lab/` via B → S → A. Bind the response to the
  resolved peer and request ID. Use 128-byte chunks, one outstanding at
  a time. Every DATA and RECEIPT crosses two links and S checks authority
  at admission and again before transmission. Setup is outside the gate.
  Use T + 1 = 2000000010 unless specified below.
* **cut**. After receiving and acknowledging one chunk, queue the next
  DATA at S. Enqueue the case 36 conflict at T + 2. Require WAIT_SYNC,
  discard, apply the conflict and require REJECT on ticket reuse. Expect
  17 frames, no delivery of the second chunk and **no output file**.
* **page**. Require 38 chunks and 38 receipts, 164 frames. Only export
  the receiver's complete, checksum-verified bytes, identical to the
  fixture, after the last acknowledgement. Verify both captures offline,
  including decryption of all application inputs and checking receipts.
  Check observed traffic against every virtual interface and zero drops.
* Only after comparing exact bytes, load each known output locally in an
  isolated offline Chrome session with page scripts disabled at 1200×900
  and 390×844. Check heading, three articles, no horizontal overflow or
  external requests, and full-page screenshot equality to the local original.

Stop on the first unexpected outcome. Retain the evidence and state a
revised hypothesis before retrying. A local file render tests the boundary
between a client and a viewer. The browser does not resolve IPvX names.
The request is an experiment-specific payload. There is no HTTP mapping,
web origin model, general-purpose renderer for untrusted content, or
adopted application protocol here.

## Local measurements on 2026-12-19 UTC

The [procedure](https://github.com/relcom-technologies/ipvx-research/tree/b97b1970e0ce6f6fb3ba293c0cbd5cc27dfecd57/experiments/content-001)
and [measurement code](https://github.com/relcom-technologies/ipvx-research/tree/501831a83c1be2b065f23488347e60031651fb98/experiments/content-001)
preceded both first runs. Both used the same local Linux ARM64 image
and Go decision binary as STACK-013. The labels in the table identify
the decision worker. The relay and both endpoints use Python throughout.
Before measurement we added an opt-in switch to check RECEIPT with
the same queue, binding, session and lifetime rules as DATA. The
earlier experiments still default to DATA only.

| Port | Capture | Frames | Ethernet bytes | Chunks at B | Receipts at A | File at B |
|---|---|---:|---:|---:|---:|---|
| [Python](evidence/python/report.json) | [cut](evidence/python/cut.pcap) | 17 | 11,758 | 1 | 1 | Absent |
| Python | [page](evidence/python/page.pcap) | 164 | 177,256 | 38 | 38 | [4,788 bytes](evidence/python/received.html) |
| [Go](evidence/go/report.json) | [cut](evidence/go/cut.pcap) | 17 | 11,758 | 1 | 1 | Absent |
| Go | [page](evidence/go/page.pcap) | 164 | 177,256 | 38 | 38 | [4,788 bytes](evidence/go/received.html) |

Both incomplete transfers ended with the second DATA present at S and
absent at B. The process log reports WAIT_SYNC then REJECT. The
supervisor checked file absence before launching the complete transfer.
The capture alone cannot prove either the cause or file absence. Kernel
counters and the C frame decoder agreed with the two sets of captures,
with zero reported drops. Python and Go both decrypted the test traffic
and checked each acknowledgement against its chunk. These are local
cross-checks by the same contributor. Public fixture keys, a fixed
clock and an in-process server make this unsuitable for production.

The original and both outputs rendered identically on this host in
Chrome 159.0.8154.108 with Playwright 1.56.1. No HTTP(S) resource was
requested. The observed full-page PNG hashes below record this run.
Compare images within a run because installed fonts and browser builds
can change the pixels.

| Viewport | PNG dimensions | SHA-256 for each of the three renders |
|---|---|---|
| 1200×900 | 1200×906 | `96fc7ed199ce4a75da0b56680964dc3f73d8a44849cc367f1debce1578a00980` |
| 390×844 | 390×1258 | `fe6c14de77a32447d8d070e6751b6256ad0cf90712d46d567e1aca4bd44eaaa8` |

## Reproduction

Use the [STACK-013](../stack-013/README.md#offline-verification)
dependencies from the project root. Neither replay requires a network.

```sh
set -eu
lab=experiments/content-001
python3 -B -m unittest discover -s "$lab" -v
for w in python go; do
  python3 -I -B "$lab/verify_content.py" "$lab/evidence/$w" "$w"
done
(cd experiments/interop-001/goreceiver && GOPROXY=off GOTOOLCHAIN=local go test -tags stacklab -count=1 -run '^TestEthernetPageReplay$' .)
```

For the optional host display check, copy this directory into a clean
temporary project with a local Playwright installation. Set `CHROME` to
the Chrome executable or use an installed Playwright Chromium. Run
`node content-001/display.mjs` there. It pins the HTML bytes before
loading local copies and saves the six images in a new private directory.
The page context is offline with scripts and service workers disabled.
No browser is required in CI.

For fresh measurements on an isolated local Docker engine, follow the
[STACK-013 build](../stack-013/README.md#reproduction-on-a-disposable-local-docker-engine)
through the image build only. Use its empty archive directory and replace
the loop with the following. Preserve failed attempts. Only compare
the Go worker hash to the binary used to build that image.

```bash
set -euo pipefail
for w in python go; do
  bash experiments/stack-013/capture.sh "$image" "$out" "$w" content
  mkdir "$out/$w"
  tar xf "$out/$w.tar" -C "$out/$w" report.json progress.jsonl page.pcap cut.pcap received.html
  python3 -I -B experiments/content-001/verify_content.py "$out/$w" "$w"
done
shasum -a 256 "$b/portlab"
```
