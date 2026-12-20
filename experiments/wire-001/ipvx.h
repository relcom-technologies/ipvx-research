/* Structural decoder for the experimental BCP 0.2 Ethernet profile.
 * No OS calls, allocation, cryptography or network admission.
 */
#ifndef IPVX_WIRE_001_H
#define IPVX_WIRE_001_H

#include <stddef.h>
#include <stdint.h>

enum ipvx_status {
    IPVX_PARSED = 0,
    IPVX_MALFORMED_HEADER = 1,
    IPVX_UNSUPPORTED_VERSION = 2,
    IPVX_PROFILE_MISMATCH = 3,
    IPVX_NONCANONICAL = 4,
    IPVX_PACKET_TOO_LARGE = 5,
    IPVX_ROUTE_INVALID = 15
};

enum ipvx_kind {
    IPVX_HELLO = 1,
    IPVX_CHALLENGE,
    IPVX_CONFIRM,
    IPVX_ROUTE,
    IPVX_DATA,
    IPVX_RECEIPT,
    IPVX_ERROR
};

/* Borrowed spans point into the caller's Ethernet frame. Do not retain them
 * after releasing or reusing its storage. Null means absent for this kind.
 * A checkpoint is 80 bytes, a session and each NFT are 32 bytes.
 */
struct ipvx_view {
    const uint8_t *checkpoint;
    const uint8_t *session;
    const uint8_t *nodes[8];
    const uint8_t *ciphertext;
    uint64_t sequence;
    uint16_t ciphertext_size;
    uint8_t kind;
    uint8_t node_count;
    uint8_t hop;
};

/* Pass one untagged Ethernet frame, excluding FCS, a locally configured
 * 32-byte profile and separate writable output storage. On rejection the
 * view is cleared. IPVX_PARSED never indicates signature or policy validity.
 */
enum ipvx_status ipvx_parse(const uint8_t *frame, size_t length,
                            const uint8_t profile[32], struct ipvx_view *out);

/* Borrowed 32-byte initiator nonce from a successfully parsed handshake.
 * Returns NULL for other kinds. Its lifetime is that of the frame. */
const uint8_t *ipvx_initiator_nonce(const struct ipvx_view *view);
#endif
