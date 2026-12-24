# STACK-001, local integrated failover exercise

**Proposed offline procedure, 2026-12-18.** This exercise combines the
[roadmap](../../docs/ipvx-roadmap.md) prototypes. It is separate from the
authorized-read-only Helios check and NET-001-L. No Sepolia, wallet, IP
service, host network change, live deployment or version assignment.

## Hypothesis

One application transfer can survive loss of a relay and its last returning
receipt using a second pre-authorized path. A later policy withdrawal must
stop even a valid, fresh, already constructed packet on that surviving path.

## Topology and inputs

Four local child processes represent endpoints A and B and relays R and S.
Each generates its own signing and encryption keys. Only public keys go to
the parent. The parent supplies a test registry and a logical clock, routes
bytes between stdin/stdout pipes and can terminate its own relay. No child
has a socket API available to this Python harness. A pipe models a link,
with the parent controlling delivery and faults. These processes share an
operator and OS. The harness is not a security sandbox.

- Each node starts from a provisioned BOOTSTRAP-001 pin set. Three of four
  local test witnesses endorse the initial registry and naming root. The
  committed synthetic state contains all public registrations plus the
  fixed policy schema and revocation indicator. No blockchain finality is
  asserted. The signed commitments are distributed by the parent.
- Use NAME-001 to resolve the peer by name and validate its current NFT,
  owner and key epoch against the same snapshot. Use fresh BCP 0.2
  HELLO, CHALLENGE and CONFIRM frames on each adjacency. No prefilled
  sessions or cached routes. Advertise both endpoints in both directions.
- R has lower cost. S has distinct edges and sessions. Use ROUTE-001
  to select a path separately for each DATA or RECEIPT. On the compact
  variant, learn context on the first full packet per hop and reconstruct
  subsequent packets before BCP verification. No compact EtherType is used.

## Procedure and failure criteria

1. Transfer a deterministic stream with STREAM-001, 128 bytes per chunk,
   up to eight outstanding messages. The target comparison uses 1,000,000
   bytes with A sending full frames and B sending compact records in the
   reverse run. Both endpoints must report the same complete SHA-256.
2. At the end of the first batch reaching halfway, deliver its final DATA
   but withhold its reverse receipt. Close R and wait for its process to
   exit before delivering another packet. Report link loss to both endpoints.
   Do not update the registry. Advance the test clock to the timeout.
3. Require a retry via S with the same message ID, a fresh packet ID and
   exactly one DUPLICATE delivery. The receiver must not append the same
   bytes twice. All remaining transfers must use S in both directions.
4. Sign a fresh DATA probe while the path is permitted. Then commit a
   second checkpoint withdrawing that direction's connection. Require S
   to reject the in-flight probe with POLICY_DENIED and its source to
   report NO_AUTHORIZED_ROUTE. Neither may emit a forwarded DATA frame.
5. Any missing, malformed, unexpected or late control result fails the
   exercise. Bound each local child response to ten wall seconds. Bound
   transfer input to 1,000,000 bytes per run and the logical clock to four
   seconds after link setup. No retries other than the specified lost
   receipt. Retain the block and transfer digests and aggregate link counts.

This measures correctness under injected events. Detection latency and
physical throughput cannot be inferred. No independent implementation,
native consensus, separate site or 1,000,000,000-byte release run is implied.

## Reproduce from a checkout

Use CPython 3.13 on Linux or macOS with the pinned Python dependencies in
`adapters/bcp02/requirements.lock` installed. Run from the repository root.
The tests include smaller transfers in all four direction/encoding pairs
and check the measured counters and digests. The two longer commands use
new keys and therefore produce different packet and checkpoint digests.

```sh
python3 -B -m unittest discover -s experiments/stack-001 -v
python3 -I -B experiments/stack-001/exercise.py --bytes 1000000
python3 -I -B experiments/stack-001/exercise.py --bytes 1000000 --reverse --compact
```

## Results on 2026-12-18

Both [recorded runs](result.json) used revision
`43e6ba6dbb411ec85c6f572ae0bc238fe312d7c8`. The output matched the
input in each direction. The deterministic input byte at zero-based offset
i is i modulo 251. Each round acknowledged 7,813 unique chunks.

| Observation | A to B, full | B to A, compact |
|---|---:|---:|
| Plaintext bytes | 1,000,000 | 1,000,000 |
| Last chunk delivered through R | 3,908 | 3,908 |
| Duplicate deliveries through S | 1 | 1 |
| Full frames entering link receivers | 31,275 | 28 |
| Compact records entering link receivers | 0 | 31,247 |
| Sum of body bytes over all hops | 34,794,384 | 16,046,184 |
| Local elapsed transfer time (ms) | 15,209 | 14,486 |

Both retries preserved the original message ID and changed the packet ID.
After the second signed statement S rejected the in-flight packet with
`POLICY_DENIED` and the sender reported `NO_AUTHORIZED_ROUTE`. The byte
totals include control frames, the duplicate and the withdrawal probe,
excluding pipe metadata, framing addresses and the undelivered receipt.
Wall time includes process communication and relay shutdown. The protocol
timers use the injected logical clock. These two runs change both direction
and encoding, so their times cannot isolate the effect of compression.

During development the first bootstrap attempt failed on an extra edge
constructor argument. A later negative test exposed a name error incorrectly
passed to the BCP error-number table. Both were corrected before measurement.
The original NET-001-L failure remains a separate result.

## Disk-backed variant

The optional [disk exercise](disk_exercise.py) uses the same four actors,
clock and admission limit. Put the application file and BCP journal on
disk in each actor's own temporary directory. The controller passes no
paths or raw file handles. Use the existing BCP journal unchanged with
SQLite synchronous FULL. Close and reopen the endpoint databases read-only.
Check database integrity, the final checkpoint and exact row counts.
Expect one new delivery and one completed receipt for each unique chunk.
The final rejected probe adds one request without a receipt. A retry
must not add a delivery or change the completed result.

Run the small tests above, then use these two commands separately. The
clock for transfer duration includes file sealing, encryption, delivery,
journal writes and the relay exit. Setup, generation and indexing, final
inspection and teardown are outside the timed interval.

```sh
python3 -I -B experiments/stack-001/disk_exercise.py --bytes 1000000
python3 -I -B experiments/stack-001/disk_exercise.py --bytes 1000000 --reverse --compact
```

The tests also reopen test journals after immediate process exit following
a commit. A database page limit simulates a full database without filling
the filesystem. Output on failure must not include a new request or receipt.
No power-loss, application resume, atomic commit across file and journal,
or hardware persistence claim follows. Test cleanup deletes disposable
directories. Deployed systems need durable storage and retention controls.

### Disk results on 2026-12-18

The [two measurements](disk-result.json) used revision
`20b557659a1162a009dee489d85030813f6f509e` and SQLite 3.45.3 on
arm64 macOS. Each file contained 1,000,000 bytes. After the relay exit
at chunk 3,908 the alternate path delivered one duplicate. The two
destination digests and the in-memory reference agreed. Each receiving
database showed 7,813 deliveries. Each sending database showed 7,814
requests and 7,813 completed receipts. The last request was the refused
post-withdrawal probe.

| Observation | A to B, full | B to A, compact |
|---|---:|---:|
| Sender journal bytes | 5,107,712 | 5,115,904 |
| Receiver journal bytes | 1,523,712 | 1,527,808 |
| Local transfer time (ms) | 50,660 | 38,096 |

The databases above exclude application files, bootstrap and transient
rollback files. These measurements do not predict the size of indexes
or write rates at one billion bytes. Both directions use local pipes.

In the separate capacity test SQLite automatically rolled back on the
first page allocation over the limit. The subsequent explicit rollback
raised a generic error over the original SQLITE_FULL. The disk actor
now checks both errors, emits a local diagnostic without paths and exits.
The pinned BCP core is unchanged. The test confirmed the committed prefix
survived and the refused request and its receipt were absent.
