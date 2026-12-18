# STACK-003 · Recovery across a process exit

**Offline experiment.** Preserve the BCP 0.2 wire profile and [STREAM-001
records](../stream-001/README.md). Extend [STACK-001](../stack-001/README.md)
with recoverable file progress. Each of four separate local actors receives
its own random test material and communicates through pipes. Socket use is
disabled in the actors. One test supervisor supplies the four test identities,
restart secrets and synthetic signed registry. The protocol clock is logical.

## Procedure

Use the original A–R–B and A–S–B paths with BCP encryption in both directions.
At the specified boundary, the actor exits immediately with status 47 without
cleaning up. Start a new process in its private directory. Reopen the signed
checkpoint and BCP journal, verify the name, original identity and permissions,
check the authenticated transfer state and re-read the file. Start with no
sessions or routes. Repeat the handshakes and route announcements. Offer an
old frame and require AUTH_FAILED. Stop R and withdraw its local links. Continue
through S without a registry change. Check the reopened file digest, then
publish a signed withdrawal. Expect POLICY_DENIED at S and NO_AUTHORIZED_ROUTE
at the sender. Reopen both databases and check every aggregate count.

| Fault | Interrupted actor | Boundary |
|---|---|---|
| after-delivery | Receiver | BCP has recorded the message before application processing |
| after-sync | Receiver | Contiguous bytes are synced before saving the cursor |
| during-commit | Receiver | SQLite updated the cursor inside an uncommitted transaction |
| after-commit | Receiver | Cursor committed before sending a receipt |
| before-link | Receiver | Full verified file committed, destination still absent |
| after-link | Receiver | Exclusive hard link created before directory sync |
| after-receipt | Sender | BCP recorded the receipt before the application advanced |
| sender-commit | Sender | Application progress committed before the command reply |
| after-reserve | Sender | Attempts charged before any packet from that batch left |

Use a file of 8,193 bytes for all nine boundaries in both directions. Stop
at the end of the first batch crossing halfway, or at the last chunk for
link faults. Reserve the next batch for the after-reserve case. Two larger
tests use 1,000,000 bytes for after-sync A to B and after-receipt B to A.
Require a retry with unchanged message identity and a new packet ID only
for a delivered chunk with a missing application confirmation. A repeat
must not add a delivery. Every acknowledged chunk needs its original BCP
row. The final refusal probe adds a request with no corresponding receipt.

```sh
python3 -B -m unittest discover -s experiments/stack-003 -v
python3 -I -B experiments/stack-003/exercise_restart.py after-sync --bytes 1000000
python3 -I -B experiments/stack-003/exercise_restart.py after-receipt --bytes 1000000 --reverse
```

Use Python 3.13 on Linux or macOS with [the pinned dependencies](../../bcp/requirements.lock)
and a local filesystem supporting SQLite, fsync, locks and hard links.

## Storage contract

One admitted transfer per private actor directory. The receiver maintains
an ordered prefix and up to seven later chunks waiting for a gap. The BCP
journal commits the delivery identity first. The application writes new
contiguous bytes, syncs them, then commits the prefix length, SHA-256 and
pending chunks inside the same database using SQLite synchronous FULL.
Only then may the caller return a completed receipt. An unexpected exit
before this second commit can leave a BCP delivery with no application
confirmation. Replay is idempotent and fills the gap.

When reopening, recheck every saved chunk against the corresponding
BCP delivery, verify the prefix digest, and discard only uncommitted tail
bytes within the eight-slot window. Fail on truncation or a longer suffix.
At completion re-read and verify the whole file, commit final progress,
link it to the destination without replacing an existing file, and sync
the directory. A previous link is accepted only for the same inode.
The private staging name lives through the experiment.

The sender commits its manifest, window, attempt counters, outstanding
positions and deadlines before emitting new DATA. Re-read the input and
check every acknowledged position against the saved request and completed
receipt on restart. A reserved attempt counts even if no packet left.
Exhausting the retry budget remains a terminal failure.

Each cursor is at most 4,096 bytes and uses HMAC-SHA-256 with a separate
private local test secret. Its key is bound to the direction, sender,
receiver, bootstrap pins and exact checkpoint. A restarted endpoint needs
the same authenticated state. A newer state, including withdrawal during
the interruption, requires a separate decision and stops recovery. No
automatic rollback to the old state is allowed.

## Limits

Trusted local directories, one writer, a surviving supervisor and a
continuous monotonic clock are assumed. The controller passes test keys
through inherited private pipes and never includes them in reports.
A MAC cannot detect rollback of the complete storage image. There is no
production key recovery, reboot or power-loss test. Recovery after a crash
during initial provisioning or before any cursor exists is outside scope.
A fresh checkpoint transition during transfer needs a separate design.
The experiments use no live registry, physical links or external operators.

## Results on 2026-12-18

The [20 local runs](result.json) used revision
`f506be112e425d721169283e8de7228c9da1d0b2`. All 18 short transfers
survived the specified interruption. For the two link faults the receiver
reopened all 8,193 bytes. The retry returned a receipt without appending
a second copy. No session survived an endpoint restart.

Both 1,000,000-byte runs restored a confirmed prefix of 500,096 bytes.
Each needed one retry through S and delivered 7,813 unique chunks in
7,814 attempts. Each sender journal had 7,813 completed receipts plus
one request left without a receipt after the withdrawal probe. The SHA-256
of each reopened output matched the independent byte pattern. Separate
tests reject withdrawal during an outage, changed keys, missing journals,
damaged bytes, forged cursors and an exhausted retry budget.
