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
