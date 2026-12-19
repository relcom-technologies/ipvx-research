/* Offline BCP 0.2 signed-event exercise. Public registration data only. */
#ifndef IPVX_ROUTE_009_EVIDENCE_H
#define IPVX_ROUTE_009_EVIDENCE_H

#include "link.h"

enum { IPVX_NODES = 42, IPVX_EDGES = 104, IPVX_PROOFS = 16 };

struct ipvx_registration {
    uint8_t mac[6], owner[20], roles;
};
struct ipvx_edge {
    uint8_t rule[32], from, to;
};
/* The profile compiler validates version 1, epoch 1, all enabled,
 * all edges allowed in both policies, mask 7, limit 7, MTU 1500. */
struct ipvx_policy {
    struct ipvx_registration nodes[IPVX_NODES + 1]; /* Indexed from 1. */
    struct ipvx_edge edges[IPVX_EDGES];
    uint8_t connections[2][32]; /* Source 1, then source 2. */
};
struct ipvx_registry {
    uint8_t profile[32], checkpoint[80], keys[IPVX_NODES + 1][32];
};

struct ipvx_hello_proof {
    uint32_t us;
    uint8_t initiator, nonce[32];
};
struct ipvx_session_proof {
    uint32_t us;
    uint8_t sid[32], transcript[248];
};
struct ipvx_port_proofs {
    struct ipvx_hello_proof hellos[IPVX_PROOFS];
    struct ipvx_session_proof sessions[IPVX_PROOFS];
    uint8_t hello_count, session_count;
};
/* One observer per local history. Volatile device state resets at each
 * boot. Only the observer can retain public evidence across boots. */
struct ipvx_observer {
    struct ipvx_links device;
    struct ipvx_port_proofs ports[2];
    uint32_t last_us;
    uint8_t node, booted;
};

/* Platform supplies pure Ed25519 verification and SHA-256. Return 1
 * on success, 0 otherwise. All buffers are borrowed for one call. */
int ipvx_verify(const uint8_t key[32], const uint8_t sig[64],
                const uint8_t *msg, size_t length);
int ipvx_sha256(const uint8_t *data, size_t length, uint8_t digest[32]);

enum ipvx_check {
    IPVX_CHECK_OK = 0, IPVX_CHECK_FORMAT, IPVX_CHECK_LINK,
    IPVX_CHECK_POLICY, IPVX_CHECK_TIME, IPVX_CHECK_PROOF,
    IPVX_CHECK_SIGNATURE, IPVX_CHECK_CAPACITY, IPVX_CHECK_HASH
};

/* Zero the observer before the first event of each history, then set
 * node to 7 or 13. Record starts with u32 time, u8 op, u8 port/mask,
 * u16 frame length, Ethernet bytes. All integers big-endian.
 * Use disjoint buffers. Keep the provisioned policy, registry and node
 * fixed for one history. Serialize all calls for this observer.
 * On check failure the observer and answer stay unchanged. On success
 * the device decision (including 2 and 3) is in answer[0]. */
enum ipvx_check ipvx_checked_record(struct ipvx_observer *obs,
    const struct ipvx_registry *registry, const struct ipvx_policy *policy,
    const uint8_t *record, size_t length, uint8_t answer[201]);

#endif
