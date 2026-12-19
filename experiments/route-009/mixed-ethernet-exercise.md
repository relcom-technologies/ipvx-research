# IPvX ROUTE-009 Ethernet worker exercise

Implement one transit router for a private 42-node Linux Ethernet lab.
Use the same executable at node 7 and node 13 in separate trials. The other
41 nodes, including endpoints 1 and 2, belong to the fixture. The worker
verifies and builds signed BCP 0.2 frames. It forwards opaque DATA and
RECEIPT packets without decrypting them.

## What to implement

Read [TRANSIT.md](TRANSIT.md) for registry construction, wire rules,
initial discovery, session replacement, forwarding and control budgets.
Use [NOTES.md](NOTES.md) for field bindings, sequence numbers and return
proofs. Its reference to the original START.md means TRANSIT.md here.
Use `registry.json`, `parameters.json` and `wire-format.json` as fixed
inputs. Use `checkpoint-example.json` only to check the public calculation.
Embed the required static data in your build. The worker receives only
the runtime inputs below. This task contains the specification and public
data. Full trials require a separate, trusted lab fixture.

This document replaces the queue launch, key registration, model clock,
JSON line exchange, omissions, halt command and final controller result in
TRANSIT.md. There is no queue controller to implement. Your worker owns
its timers and reads and writes complete binary Ethernet frames on two
inherited ports. Keep readiness, probe selection and pending attempts
locally. Record decisions as events. The fixture supplies the local test
identity, monitors process exits and assembles the capture.

## Isolation and launch

Run only in your own disposable offline lab with reviewed code. Freeze
the source revision, build instructions, toolchain, image identity and
SHA-256 of the installed executable before the first comparison. A trusted
local supervisor creates 52 private Ethernet pairs without IP addresses
and binds the sockets before launching workers. Workers receive no network
capabilities. Do not grant privileges to submitted code, create sockets,
configure interfaces or use any external service, host mount, wallet,
production key or live registry. The reviewer receives data only.

The reference envelope uses Linux arm64, a read-only root, no external
network, 4 CPUs, 2560 MiB of memory, at most 192 tasks and a 96 MiB
`/tmp` tmpfs with `noexec,nosuid,nodev`. The outer timeout is 88 seconds
with 2 seconds for termination. The operator supplies a fresh isolated
container per trial and records its limits. At worker entry require
`/.dockerenv`, the read-only flag on the root filesystem and the
following values in `/proc/self/status` after trimming whitespace.
Require `NoNewPrivs=1`, `Seccomp=2` and sixteen hexadecimal zeroes for
each of `CapEff`, `CapPrm`, `CapInh` and `CapAmb`. Stop on missing or
inconsistent fields. These local checks cannot establish whether the
operator reused a container.

The existing launcher invokes the following executable and argument.

```text
/opt/lab/bin/nine -test.run=^TestRouteNineEthernetChild$
```

The environment contains `IPVX_ROUTE_NINE_ETHERNET=1` and `GOMAXPROCS=2`.
Standard input and output are unused. The working directory is
`/tmp/nine-N` with mode 0700, where N is the assigned decimal node number.
The argument, receipt names and signature domain are fixed for compatibility.
Any implementation language may use them. No vendor SDK is required.

## Bootstrap for each process

Read `start.json` from the working directory. It contains one compact
ASCII JSON object under 16,384 bytes without a trailing LF. Member names
are case-sensitive. Use decimal integers and lowercase hex without prefixes.
Reject missing, duplicate or unexpected fields and inconsistent values.

| Field | Type and meaning |
| --- | --- |
| `Node` | Integer 7 or 13 |
| `Generation` | Integer 0 on initial launch or 1 on restart |
| `Restart` | Boolean indicating a scheduled restart of this node, true in both generations if scheduled |
| `Origin` | Positive integer, common Linux CLOCK_MONOTONIC origin in microseconds |
| `FDs` | Two distinct inherited descriptor numbers, each at least 3, in the order below |
| `Roster` | Array of 42 pairs in node order 1 through 42. Each pair is an array of two 64-character hex strings, Ed25519 public key first and X25519 public key second |
| `Sender`, `Kind`, `Phase` | All three present only at the selected delayed receiver. Integer peer `20-Node`, integer 2 or 3, and string `pending` or `installed` |

Generation 1 requires `Restart=true`. The optional delay fields belong to
the local input fixture only. They may also appear before the scheduled
stop. Keep them out of routing and session decisions. The worker receives
no schedule name or expected answer.

The trusted local launcher creates a fresh synthetic identity once per
trial. Read the same private `local.bin` on each launch. Require a regular
file with mode 0600 and exactly 144 bytes. Offsets start at zero.

| Offset | Bytes | Contents |
| ---: | ---: | --- |
| 0 | 32 | Raw Ed25519 private seed |
| 32 | 32 | Raw X25519 private key |
| 64 | 80 | Encoded checkpoint as defined in TRANSIT.md |

Require 84 distinct nonzero public keys. Derive both local public keys
and compare them to `Roster[Node-1]`. Compute the checkpoint from this
roster and the fixed registry and compare all 80 bytes. Stop on any
missing or inconsistent state. Never regenerate keys on restart. Keep
private material inside the lab's temporary storage. Never include it in
diagnostics, archives or review inputs.

Start each generation with empty sessions, attempts, provisional flags,
answered flags, sequence counters, receive floors, routes, held input
and outgoing work. Reset the control budget and HELLO timing. The clock
and local identity persist across generations.

## Ports and clock

| Node | FDs[0] toward 1 | FDs[1] toward 2 |
| --- | --- | --- |
| 7 | peer 4 on `r7p4` | peer 13 on `r7p13` |
| 13 | peer 7 on `r13p7` | peer 19 on `r13p19` |

Check each descriptor is an AF_PACKET SOCK_RAW socket bound to the named
interface's index and EtherType 0x88b5. Preserve nonblocking mode shared
with the watchdog. Receive only host or broadcast frames on that port.
Check the source MAC against the adjacent peer and the destination against
the frame kind. Use the complete Ethernet bytes defined in TRANSIT.md,
with no FCS, VLAN or added padding. Reject truncation and frames over
1514 bytes. Require a full write on every transmission.

Use `us = floor(CLOCK_MONOTONIC_nanoseconds / 1000) - Origin` throughout.
Record nondecreasing integer microseconds. Trusted UTC in seconds is
`2000000000 + floor(us / 1000000)`. Do not reset the clock after a stop.

1. Record boot after loading and checking local state. The supervisor
   schedules the first launch at 140,000 us for node 7 and 420,000 us for
   node 13. Boot is due within 250,000 us of the scheduled launch.
2. Initially process arrivals as they become available. Discovery starts
   100,000 us after actual boot. Initial probe sets are [13] for node 7
   and empty for node 13. On generation 1 wait until boot plus 400,000 us
   and send both HELLOs before reading any queued input.
3. Use the probe eligibility rules in TRANSIT.md throughout the generation.
   At each due timer process eligible ports in descriptor order. Advance
   the scheduled deadline by 3,200,000 us. Allow at most 250,000 us of
   lateness. Wait for input only until the next applicable deadline or
   stop. Process events serially, serving simultaneous readable ports in
   descriptor order. Finish each decision and its output before the next.
4. If `Generation=0` and `Restart=true`, stop at 13,600,000 us. Otherwise
   finish at 27,000,000 us. Require readiness and no pending attempt,
   held input or queued transmission. Record the end event within 250,000 us
   of its deadline and save both files below. For a scheduled stop, the
   worker then terminates itself with SIGKILL. Otherwise exit with status 0.
   Fail the trial on any unexpected input, invalid state, missed bound,
   I/O error or incomplete work.
5. The watchdog confirms the stop by 13,900,000 us, accounts for arrivals
   during downtime and launches generation 1 after 6,500,000 us from the
   observed exit. The same boot allowance applies. There is no fixed
   restart timestamp of 20,100,500 us in this exercise.

The local allowances and the trial-wide deadlines below all apply.
They cannot be added to extend a deadline. For example, a stop observed
at 13,900,000 us and a new boot at 20,650,000 us would delay the first
recovery HELLO until 21,050,000 us. That already misses the 20,950,000 us
return deadline on the other recovering link. Record a failed trial if
any deadline is missed. Keep the 400,000 us wait and retry spacing fixed.

## One delayed input per trial

The receiver fixture holds the first frame from `Sender` with BCP kind
`Kind` received at or after 13,600,000 us. Record `rx` and then `defer`.
Keep the exact bytes private to the input fixture. Continue handling
the other traffic normally. Charge the held frame once, when presented
to the router. There is no second wire receipt and no intentional loss.

Present the original bytes at the first matching local trigger on the
same port after deferral. In the pending phase process the trigger's
transmission before presenting the old reply and before reading any
reply to the second attempt.

| Kind held | `pending` trigger | `installed` trigger |
| --- | --- | --- |
| 2, CHALLENGE | Send the second HELLO | Accept the short return ROUTE on the new session |
| 3, CONFIRM | Send the second CHALLENGE | Send the short return ROUTE on the new session |

Record `resume` at presentation. Use the ordinary verified receive path
at that time. The fixture requires presentation strictly before the first
recovery HELLO transmission time plus 5,000,000 us. The offline reviewer
compares the initiator's signed transmission time with the receiver's
signed resume time. A responder only observes its local HELLO arrival.
Do not infer a peer transmission timestamp or modify the wire format.
The worker uses its ordinary inclusive deadline from NOTES.md. Require an
authenticated `superseded` decision with no output. Preserve the current
attempt, active session, sequence state, routes, provisional and answered
flags and readiness. Only the budget and clock advance. A signature error
cannot count as supersession. In the selected receiver's final generation
require exactly one presentation. All other generations have none.

## Generation event file

Create `/tmp/router-N-G.json` where G is the generation number. Write one
compact ASCII JSON array of events in local order without a final LF.
Each event is an array. In the table, `t` is the event time in us, `p`
is the numeric peer and `h` is the 64-character lowercase hex SHA-256
of the entire Ethernet frame, including its 14-byte header.

| Event shape | Meaning |
| --- | --- |
| `[t,"boot",G]` | First event of the generation |
| `[t,"rx",p,h]` | Record immediately after reading a complete frame |
| `[t,"tx",p,h]` | Record immediately before writing a complete frame |
| `[t,"prefer",p,h]` | Suppress the response to a crossed HELLO |
| `[t,"hold",p,h]` | Withhold an ordinary ROUTE while still unready |
| `[t,"reject",p,h,code]` | `"POLICY_DENIED"` for HELLO spacing or `"AUTH_FAILED"` for the previous session's ROUTE during recovery |
| `[t,"defer",p,h]` | Input fixture stores this reply after its rx |
| `[t,"resume",p,h]` | Present the same reply at the specified trigger |
| `[t,"superseded",p,h]` | Decision immediately following resume |
| `[t,"halt",0]` | Last event before saving the scheduled stop |
| `[t,"finish",G]` | Last event of a normal exit |

Each receive disposition directly follows its associated input and repeats
the same peer and digest. Successful ordinary processing has no extra
decision record. Log any resulting transmissions. Do not record a timer
event, a second rx for resume, or the watchdog's `down` and `drop` events.
The segment limit is 262,144 bytes. The entire signed node history,
including watchdog entries and both generations, is limited to 1024 events.

## Signed generation receipt

This file is separate from BCP RECEIPT traffic. Create `/tmp/go-G.json`
for every generation. The following table specifies every field of the
unsigned object.

| Field | Value |
| --- | --- |
| `node`, `generation` | Integers N and G |
| `checkpoint` | 160 lowercase hex characters encoding the saved checkpoint |
| `events_sha256` | Lowercase hex SHA-256 of the exact generation event file, including boot and halt or finish |
| `executable_sha256` | Lowercase hex SHA-256 of the installed executable bytes at `/opt/lab/bin/nine` |
| `counters` | Object with exactly the five entries below |

Reset all counters on boot. Use JSON integers for the following values.

| Counter | Definition |
| --- | --- |
| `counts` | Array of seven integers. Index 0 is zero. Indices 1 through 6 count local transmissions by BCP kind, including any subsequently deferred by the peer. |
| `boots` | Always 1 for this segment |
| `installs` | Count every local installation on sending or accepting CONFIRM, including provisional installations. A deferred CONFIRM counts at the sender only. |
| `replacements` | Count installations replacing an active session on the same port within this generation, including a provisional predecessor. |
| `direct` | Count locally transmitted one-node return ROUTEs. |

Canonical JSON uses ASCII, recursively sorted object keys in ascending
byte order, decimal integers, compact arrays and objects, and no whitespace
or trailing LF. The unsigned top-level key order is `checkpoint`, `counters`,
`events_sha256`, `executable_sha256`, `generation`, `node`. Inside `counters`
use `boots`, `counts`, `direct`, `installs`, `replacements` in that order.
Sign the concatenation of the ASCII bytes
`IPvX/ROUTE-009/go-receipt`, one zero byte and the canonical unsigned
object with pure Ed25519 using the local test signing key. Add
`signature` as 128 lowercase hex characters. Write the canonical signed
object followed by exactly one LF, at most 4096 bytes including the LF.
Exclusively create both output files with mode 0600, check complete
writes, sync and close them before terminating. Keep `local.bin`, `start.json`
and all private working files out of the evidence.

## Trial matrix and review

Use fresh synthetic identities and a fresh disposable lab per trial.
Run placement 7, then placement 13. For each placement iterate the rows
below in order, then `challenge`, `confirm`, then `pending`, `installed`
as the innermost loop. Each trial delays exactly one reply on link 7–13.

| Mode | Nodes restarted | Initiator | Responder |
| --- | --- | --- | --- |
| `single` | 7 | 7 | 13 |
| `passive` | 13 | 13 | 7 |
| `cross` | 7 and 13 | 7 | 13 |

The initiator receives the delayed CHALLENGE. The responder receives
the delayed CONFIRM. Require all 52 initial links by 8,800,000 us and
return proof by 20,950,000 us on other recovering links. Require one
recovery retry and return proof by 23,950,000 us on link 7–13. Verify
the second session in both directions, including one DATA and one RECEIPT
in each direction after recovery. Each trial has six completed endpoint
exchanges and two initial route refusals. Before discovery each endpoint
(1 and 2) records one `[t,"choose",0,5,[],0,0]` for its first DATA
attempt with no available path. The endpoint sends no DATA for that
attempt. The transit worker emits no event for it. In particular these
refusals do not count as a local `reject`.

Startup retries and real clock observations can vary. Each placement
covers 12 trials, eight local
restarts, 20 signed generation receipts and six delayed inputs at your
worker. The full series uses 2,016 distinct public keys. Preserve failed
trials separately and record the reason for a repeat before running it.

The trusted supervisor assembles each capture. For review provide the
executable digest and exactly 24 data files under `go7/` and `go13/`,
named `MODE-KIND-PHASE.tar` in lowercase. Each flat uncompressed tar
contains only `ethernet.tar` and `go-0.json`, plus `go-1.json` when this
worker restarted. Outer and inner limits are 3 MiB and 2 MiB respectively.
The inner archive holds the supervisor report, public bootstrap, PCAP and
42 signed node histories. Preserve the original file digests. The reviewer
checks the receipts against these records after all processes exit.
Never submit an executable, private key or private directory for review.

The worker and watchdog share a synthetic identity. Their signatures
support consistency checks. They cannot establish which process ran,
who authored the implementation, or whether physical devices interoperate.
This exercise grants no licence, deployment permission or standard status.
