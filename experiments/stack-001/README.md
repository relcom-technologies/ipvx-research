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
