# INTEROP-007 · Transit interface for a replaceable relay

Use the [STREAM-002 wire contract](../stream-002/README.md) with
[STREAM-003](../stream-003/README.md) batch and deadline rules.
This experiment covers only the ordered bulk phase, one admitted lane
per relay and one batch outstanding. The control process has validated
the BCP opening and provisions authenticated neighbours, link keys
and grants privately. The relay has no endpoint encryption keys.
The C interface is an example binding for this lab, with no wire changes.

## Public C99 binding

Provide `relay.h` and `relay.c`. Use the standard C library and
OpenSSL 3 libcrypto for HMAC-SHA256 and constant-time MAC comparison.
Link with `-lcrypto`. No particular provider is required on a device.

```c
#include <stddef.h>
#include <stdint.h>
typedef struct ix_relay ix_relay;
ix_relay *ix_new(unsigned lane, unsigned index, uint64_t total,
                 const uint8_t *nodes, const uint8_t *context, const uint8_t *keys);
void ix_free(ix_relay *r);
int ix_grant(ix_relay *r, uint64_t now, uint64_t until);
int ix_current(const ix_relay *r, uint64_t now);
int ix_frame(ix_relay *r, unsigned side, uint64_t now,
             const uint8_t *input, size_t size, uint8_t *output, size_t capacity);
```

* No filesystem, system time, network or global mutable state inside
  the core. One caller owns the instance. Copy all inputs needed
  beyond the call. Allocate at most 512 bytes of persistent relay
  state, excluding library internals. No variable-sized arrays. Wipe
  state on free. Freeing a null pointer is safe.
* At creation require lane 0 or 1, total 1 through 1,000,000,000 and
  eight distinct one-byte node numbers in 1 through 42. Endpoints
  are 1 and 2 in either order. The relay occupies zero-based index
  1 through 6. The 32-byte OPEN context and all four 32-byte directed
  link keys must be nonzero. Reject repeated keys. The contiguous
  128-byte key buffer has upstream receive, downstream send,
  downstream receive and upstream send keys in that order. Upstream
  means toward the source. Return null on error. All pointer arguments
  require the specified storage. Reject null inputs.
* For grants apply the exact STREAM-003 predicates to the single
  lane. Use monotonically nondecreasing local microseconds. The
  initial state has no grant. A delayed or invalid grant, a clock
  regression on a mutating call or any frame failure permanently
  closes this instance. Never reset a sequence on renewal.
  `ix_current` is a read-only test for a live unexpired grant and a
  clock no earlier than the last successful mutation. A false result
  before the first grant cannot prevent that first grant. Return
  1 for success or true and 0 otherwise, including on null handles.
* Frame input and output buffers are disjoint. Side 0 receives DATA
  from the upstream neighbour. Side 1 receives ACK from downstream.
  Check the ingress port, Ethernet bytes, exact size, HMAC, context,
  kind, hop, per-direction sequence and every applicable batch field.
  Check the grant on ingress. Return 1 and write exactly size bytes
  on success. Return 0 and leave output untouched on failure.
  Only the caller writes to a device. Recheck `ix_current` at a fresh
  clock reading immediately before that write. Abort on failure
  or a short write. Never authorize a retry from the failed state.
* Use the exact hop in this direction, starting at zero at the
  transmitting endpoint. The first DATA on lane 0 starts at byte 0.
  On lane 1 it can start at any valid 10,240-byte batch boundary.
  Only endpoints can compare with the other lane. Forward the
  largest legal batch in order, waiting for its exact ACK before
  starting another batch. ACK traffic travels in reverse. End
  forwarding on that lane after the last ACK. New DATA, an old
  ACK or any other frame after that is a failure. The scheduler
  can still renew a valid grant while waiting for teardown.
* Outgoing per-direction sequence numbers start at 1 independently.
  Forward only to the next neighbour. Preserve every sealed octet.
  Only addresses, hop, sequence and link HMAC may change. The relay
  cannot establish the validity of the end-to-end tag or digest.
  No decryption, IPC, endpoint storage or payload keys in this API.
