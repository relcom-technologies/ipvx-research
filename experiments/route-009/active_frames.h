/* Frame construction for a provisioned, offline ROUTE-009 transit device. */
#ifndef IPVX_ROUTE_009_ACTIVE_FRAMES_H
#define IPVX_ROUTE_009_ACTIVE_FRAMES_H

#include "evidence.h"

/* The platform signs with this node's local test key using pure Ed25519. */
extern int ipvx_sign(const uint8_t *message, size_t length, uint8_t signature[64]);

/* Canonical bytes of a fixed-profile exchange. Both node indices have
 * already been checked. Use disjoint inputs and output. */
void ipvx_transcript(const struct ipvx_registry *r, const struct ipvx_policy *p,
                     uint8_t initiator, uint8_t responder, const uint8_t first[32],
                     const uint8_t second[32], uint8_t b[248]);

/* Build one candidate after admission and the local forwarding decision.
 * The caller supplies separate buffers and an already verified input frame.
 * HELLO and the short ROUTE take NULL, 0. Supply a fresh nonce for those
 * two and CHALLENGE. ROUTE, DATA and RECEIPT take an outgoing session and
 * sequence. Unused nonce or sid may be NULL. Time is absolute UTC seconds.
 * Return the Ethernet length or zero on failure, leaving out unchanged.
 * This function neither transmits nor commits a session or counter. */
size_t ipvx_emit(const struct ipvx_registry *registry, const struct ipvx_policy *policy,
                 uint8_t node, uint8_t peer, uint8_t kind,
                 const uint8_t *input, size_t length, const uint8_t nonce[32],
                 const uint8_t sid[32], uint64_t sequence, uint32_t now,
                 uint8_t out[1514]);

#endif
