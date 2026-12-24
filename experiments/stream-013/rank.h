#ifndef IPVX_STREAM_013_RANK_H
#define IPVX_STREAM_013_RANK_H

#include <stddef.h>
#include <stdint.h>

/* Experimental local choice only. Hold the input stable and supply a
 * separate, writable five-byte output. A malformed document returns 0
 * without writing. Valid results contain 1 (no pair) or 5 bytes. */
int ipvx_pair(const uint8_t *input, size_t length, uint8_t output[5]);

#endif
