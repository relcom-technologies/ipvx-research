# STREAM-002 · A leased bulk channel after BCP setup

## Scope and predeclared procedure

Does the file transfer survive the loss of an interior forwarding process
when every adjacent link still has carrier? Can the destination independently
reopen and verify 1,000,000,000 bytes received over Ethernet with no IP
route? Test both directions. Keep [STREAM-001](../stream-001/README.md)
and BCP 0.2 unchanged. The following proposal adds a distinct bulk protocol
in an isolated lab. It has no public EtherType or production designation.

The lab uses the [ROUTE-003](../route-003/README.md) public identities,
initial synthetic checkpoint, 42 logical nodes, 52 Linux veth pairs and
twelve signed alternatives. Run the existing 52 session negotiations
and full route discovery. Require both endpoints to learn all twelve
paths. Select the least expensive and then the least expensive with no
transit node on the original. Check each direction separately including
the connection, traffic class and ciphertext size needed for bulk.
Open both seven-hop routes with BCP DATA and a reverse RECEIPT. Keep
the route and session checks in force after opening. Renew the signed
advertisements in both directions every 1.5 seconds while transferring.
Stop using any expired grant. Allow less than five seconds per grant
and stop before the 200 second session expiry.

* Use fourteen separate Go processes for the two endpoints and the twelve
  selected transit nodes. One local Python driver owns BCP control and
  supplies each process only its admitted ports, link keys, context
  identifiers and local expiry times. Only endpoints get content keys.
  Separate setup and bulk Ethernet sockets on the same links. The one
  operator, trusted driver and public test keys give no operator isolation.
* Send the deterministic byte sequence 0 through 250 repeatedly. Bound
  each chunk to 1280 bytes of plaintext. Send at most eight chunks
  before requiring an authenticated cumulative acknowledgement. Encrypt
  each direction separately. Require a new authenticated hop envelope
  on every link and strict sequence checking. Keep only a batch in
  flight. Stage the received file on a private temporary filesystem.
  Require sync, reopen and SHA-256 verification before the final
  acknowledgement. Compute the source hash separately.
* Hold the first batch starting at floor(total / 20480) × 10240 on
  ingress to the middle relay 7. Stop its separate bulk process with
  SIGKILL before forwarding that batch. Confirm the exit, keep every
  interface up and make no registry change. No process status or fault
  offset goes to the sender as a recovery signal. After one second
  without an answer retry just the outstanding batch once on the
  disjoint route and keep using that route. Require the complete
  retry to be acknowledged within two seconds of the initial attempt.
  Abort on unexpected loss, invalid input, changed contents, expiry
  or further timeout. Allow five seconds for final file verification.
* Use a disposable Linux ARM64 container per case, no external network,
  host mounts, wallet or real credentials. Limit to 4 CPUs, 2560 MiB of
  memory, 192 tasks, 1400 MiB of temporary file storage and 220 seconds.
  Keep a read-only root. Only the supervisor sets up private veth pairs
  and opens raw Ethernet sockets. Drop capabilities before processing
  network traffic. Check that the interfaces have no IP addresses,
  the namespace has no routes and carrier stays present. Remove the
  links and temporary filesystem. Test small transfers in both directions
  first, then 1,000,000,000 bytes from 1 to 2 and from 2 to 1.
* Preserve every BCP frame. Record counts, octets and incremental SHA-256
  per directed bulk link independently at send and receive. Check exact
  agreement with Linux counters and zero drops. Require a complete
  small-case trace. For large cases retain boundary samples including
  the first, failed, retried and final batches. Full bulk captures exceed
  the available disk budget. Keep hashes separate from raw evidence.
  Require independent decoding of the samples and a second whole-file
  hash before cleanup. Preserve failed trials and amend this procedure
  before repeating.

This is a fixed-window, single-stream transfer on a closed local network.
The application writes a real file to temporary storage. It makes no
power-loss durability, congestion fairness, public-network performance
or independent implementation claim. The BCP profile authenticates the
opening exchanges. Bulk chunks use this experimental framing. They do
not represent a billion bytes of individual BCP 0.2 DATA messages.
