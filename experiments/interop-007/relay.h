#ifndef IPVX_IX_RELAY_H
#define IPVX_IX_RELAY_H

#include <stddef.h>
#include <stdint.h>

typedef struct ix_relay ix_relay;

/* Nodes are in source order. Keys are RX then TX for DATA, then for ACK. */
ix_relay *ix_new(unsigned lane, unsigned index, uint64_t total,
                 const uint8_t *nodes, const uint8_t *context, const uint8_t *keys);
/* Pin an exclusive upper deadline in the same local clock as ix_grant.
 * Valid range: 1..190000000 us. Renewals cannot move this deadline. */
ix_relay *ix_new_bounded(unsigned lane, unsigned index, uint64_t total,
                         const uint8_t *nodes, const uint8_t *context, const uint8_t *keys,
                         uint64_t hard_until);
void ix_free(ix_relay *r);

/* All times are monotonic microseconds. The deadline is exclusive. */
int ix_grant(ix_relay *r, uint64_t now, uint64_t until);
int ix_current(const ix_relay *r, uint64_t now);

/* Use disjoint buffers. Check ix_current again just before writing.
 * Discard the instance on failed transmission or any mutating call failure. */
int ix_frame(ix_relay *r, unsigned side, uint64_t now,
             const uint8_t *input, size_t size, uint8_t *output, size_t capacity);

#endif
