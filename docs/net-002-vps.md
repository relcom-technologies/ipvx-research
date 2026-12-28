# NET-002 — recovery across three VPS

On 28 December 2026 UTC we rechecked 15 completed three-site records.
Twelve distinct synthetic files of 131,109 bytes each matched byte for
byte and by SHA-256. Their combined size was 1,573,308 bytes, excluding
retries and framing. See the [measurements](../data/net-002-vps.json)
and [trial programme](https://ipvx.org/experiments.en.html#net-002).

Prague (A) and Germany (B) could exchange IPvX frames directly or via
France (R). The experiment separates two decisions. IPvX selects an
authorized sequence of peers. Ordinary IP delivers the TLS 1.3/TCP
stream between each adjacent pair. One team operated all three VPS
with synthetic registry state.

| Stage | Acceptance question | What we observed |
|---|---|---|
| A | Can the same bounded kit run at each site? | All three sites passed local preflight and clock checks. |
| B | Does the admission gate act before HELLO? | 32 negative cases produced no HELLO. Two mutually authenticated channels opened for the allowed setup. |
| C | Does delivery actually depend on R? | Two held packets gave zero deliveries. Forwarding enabled four deliveries and four network receipts across both directions. |
| D | Do the endpoints choose a live path? | Two six-round trials each delivered 24 messages, moving from direct to relay and back. Varying the cost of a healthy route was a separate loopback control. |
| E | Can a cut inside a record or a lost receipt be recovered? | In both trials blocks 97–144 used R and block 145 returned to direct delivery. |
| F | Is an open connection sufficient to declare success? | One omitted DATA and one omitted receipt each caused recovery via R while the direct connection remained open. |
| G | Can a stalled stream or late reply corrupt progress? | Three TCP zero-window stalls and three delayed-receipt episodes recovered without duplicate writes. |
| H | What if both paths disappear? | After 6.25 s without either path, recovery began at block 97 once with direct only and once with R only. |
| I | Does progress survive worker loss? | Sender, receiver and dual SIGKILL trials resumed at block 97. Gaps at A were 2.077, 2.451 and 2.102 s. Supervisors stayed up. |
| J | Does progress survive actual guest restarts? | Both guest boots changed. Linux restarted both workers before management reconnected. The relay continued forwarding after recovery. |

## Block 97 and the reboot criterion

A held 96 confirmations for 49,152 bytes. B had synchronized a further
173 bytes of the next 512-byte block. Both guests rebooted normally.
A and B verified their own files and journals and established fresh
sessions via R. A retried block 97. B compared the saved prefix and
appended only the missing 339 bytes. No confirmed block was resent.
The final block was 37 bytes. All 257 logical blocks were delivered
and confirmed, with no duplicate bytes appended.

The running relay measured 27.006 s between forwarding receipts 96
and 97, including the controlled hold. This is one observation. The
worker-only intervals and the guest interval use different observers.
We did not subtract guest monotonic timestamps across reboots.

The verifier checked each inner frame at both ends of each link,
signatures, session changes, receipt binding and actual file readbacks.
For J it also checked the boot and service identities and rejected
28 altered records. Failure to establish the observations leaves the
result inconclusive. A full retransmission from byte zero would fail
the resume criterion even if the files ultimately matched.

## Exceptions and scope

The initial B launcher could not import its staging directory. A
subsequent E attempt waited for a relay port to leave TIME_WAIT.
The first G run stopped on late probe validation. Late replies were
then recorded separately with the original deadlines. Two J attempts
stopped before reboot. The first detected a controller line-ending
bug. The second did not confirm B's readiness. Its specific cause is
unknown. Both readiness checks remained mandatory.

The [public data](../data/net-002-vps.json) identify the private records
by digest. These are operator observations, with no independent replay
of the raw captures. NET-002 does not establish native Ethernet across
sites, a live registry, independent implementations or operators, power
loss recovery, throughput guarantees or standards status. The direct
physical link proposal remains a separate exercise. No IETF text was
changed by this report.
