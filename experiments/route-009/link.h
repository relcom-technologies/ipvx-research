/* ROUTE-009 two-port session exercise. The enclosing stack supplies trusted
 * local events after peer, direction, signature, policy and time checks.
 * Never pass unverified traffic as a checked input or a committed send.
 */
#ifndef IPVX_ROUTE_009_LINK_H
#define IPVX_ROUTE_009_LINK_H

#include "attempt.h"

enum ipvx_link_operation {
    IPVX_LINK_BOOT = 0,
    IPVX_LINK_RECOVER = 1,
    IPVX_LINK_RX = 2,
    IPVX_LINK_TX = 3,
    IPVX_LINK_DENIED = 4
};

enum ipvx_link_decision {
    IPVX_LINK_REFUSED = 0,
    IPVX_LINK_OK = 1,
    IPVX_LINK_SUPERSEDED = 2,
    IPVX_LINK_WRONG_SESSION = 3,
    IPVX_LINK_WRONG_SEQUENCE = 4,
    IPVX_LINK_HOLD = 5,
    IPVX_LINK_PREFER = 6,
    IPVX_LINK_RETURN = 7
};

enum ipvx_link_flag {
    IPVX_LINK_INSTALLED = 1,
    IPVX_LINK_PROVISIONAL = 2,
    IPVX_LINK_ANSWERED = 4
};

struct ipvx_link {
    struct ipvx_attempt pending;
    uint8_t session[32];
    uint8_t flags;
    uint64_t sent, received;
};

struct ipvx_links {
    uint8_t profile[32];
    struct ipvx_link ports[2];
    uint8_t preferred, recovering;
    uint8_t owed_kind, owed_port, owed_binding[32];
};

/* Zero-initialize, set profile and begin with a boot or recovery event.
 * Serialize all calls for one device. On reset, arg is the preferred-port
 * mask and length is zero. Otherwise arg identifies a port. A frame is
 * borrowed for the call only, with separate storage from the state.
 * Only OK, HOLD and RETURN commit changes. No decision grants admission. */
uint8_t ipvx_links_step(struct ipvx_links *state, uint8_t op, uint8_t arg,
                        const uint8_t *frame, size_t length);
uint8_t ipvx_links_ready(const struct ipvx_links *state);
uint8_t ipvx_links_probes(const struct ipvx_links *state);

/* Device harness adapter. Caller guarantees four header bytes and exactly
 * the advertised number of frame bytes (at most 1514), and disjoint state,
 * input and output buffers. Encode the decision and post-event state. */
void ipvx_links_record(struct ipvx_links *state, const uint8_t *record,
                       uint8_t out[201]);

#endif
