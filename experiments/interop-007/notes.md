# C transit core

I used the supplied INTEROP-007 interface and the STREAM-002 and STREAM-003
manuals. This is a separate implementation within the same team. I did
not consult the other implementations, captures or trial archives.

* Each accepted frame has one output. The receive and send sequences
  therefore share a counter within each direction. The two directions
  advance independently. A renewal changes neither counter.
* The alternate learns its start from the first authenticated DATA. It
  checks alignment and bounds locally. Only the endpoints can check
  continuity across lanes, sealed contents and the final digest.
* I interpret disjoint buffers as disjoint ranges of the frame length.
  The core rejects overlap and stages the output until both MAC operations
  succeed. Buffers must have the storage declared by the caller.
* An observation through `ix_current` never advances time or closes the
  instance. The caller must abandon the instance on a failed pre-write
  check or a failed or short write. The last ACK ends forwarding while
  leaving the grant eligible for renewal.
