/* ROUTE-009. One caller-owned slot per configured (local port, peer).
 * Serialize access with the corresponding session installation. Initialize
 * with {0} or clear on open, reset and port reassignment. A null slot means
 * no configured link. Bindings are exactly 32 bytes and are copied on start.
 */
#ifndef IPVX_ROUTE_009_ATTEMPT_H
#define IPVX_ROUTE_009_ATTEMPT_H

#include "../wire-001/ipvx.h"

struct ipvx_attempt {
    uint8_t expected;
    uint8_t binding[32];
};

void ipvx_attempt_clear(struct ipvx_attempt *slot);

/* Start after sending a HELLO (expect CHALLENGE, use the initiator nonce)
 * or a CHALLENGE (expect CONFIRM, use its session ID). */
int ipvx_attempt_start(struct ipvx_attempt *slot, uint8_t reply,
                       const uint8_t binding[32]);

/* Check only the current attempt, after binding the authenticated peer and
 * port. A match is one prerequisite for admission, never an authorization. */
int ipvx_attempt_matches(const struct ipvx_attempt *slot, uint8_t reply,
                         const uint8_t binding[32]);

/* Retire the matching slot as part of successful installation. All three
 * operations return 1 for success, 0 for refusal. Refusal preserves the slot. */
int ipvx_attempt_complete(struct ipvx_attempt *slot, uint8_t reply,
                          const uint8_t binding[32]);

#endif
