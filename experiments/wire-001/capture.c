/* Offline reader for the little-endian Ethernet PCAP format used by NET-001-F. */
#include "ipvx.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    return -1;
}

static uint32_t le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t block(const uint8_t *p)
{
    uint64_t value = 0;
    unsigned i;
    for (i = 0; i < 8; ++i)
        value = (value << 8) | p[i];
    return value;
}

static int read_capture(FILE *fp, const uint8_t profile[32])
{
    static const uint8_t expected[24] = {
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 255, 255, 0, 0, 1, 0, 0, 0
    };
    uint8_t header[24], frame[1514];
    uint64_t index = 0;
    int rejected = 0;
    if (fread(header, 1, 24, fp) != 24 || memcmp(header, expected, 24))
        return 2;
    puts("index,seconds,micros,bytes,parse_status,kind,block,nodes,hop,sequence,ciphertext_bytes");
    for (;;) {
        struct ipvx_view v;
        enum ipvx_status status;
        uint32_t length;
        size_t got = fread(header, 1, 16, fp);
        if (!got && feof(fp) && !ferror(fp))
            break;
        if (got != 16 || le(header+4) >= 1000000)
            return 2;
        length = le(header+8);
        if (length != le(header+12) || length < 14 || length > sizeof frame)
            return 2;
        if (fread(frame, 1, length, fp) != length)
            return 2;
        status = ipvx_parse(frame, length, profile, &v);
        if (status != IPVX_PARSED)
            rejected = 1;
        printf("%" PRIu64 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%d,%u,%" PRIu64 ",%u,%u,%" PRIu64 ",%u\n",
               ++index, le(header), le(header+4), length, (int)status, (unsigned)v.kind,
               v.checkpoint ? block(v.checkpoint) : UINT64_C(0), (unsigned)v.node_count,
               (unsigned)v.hop, v.sequence, (unsigned)v.ciphertext_size);
    }
    if (fflush(stdout) || ferror(stdout) || !index)
        return 2;
    return rejected;
}

int main(int argc, char **argv)
{
    uint8_t profile[32];
    size_t i;
    FILE *fp;
    int status;
    if (argc != 3 || strlen(argv[1]) != 64) {
        fputs("usage: capture PROFILE_HEX FILE.pcap\n", stderr);
        return 2;
    }
    for (i = 0; i < 32; ++i) {
        int high = nibble(argv[1][2*i]), low = nibble(argv[1][2*i+1]);
        if (high < 0 || low < 0)
            return 2;
        profile[i] = (uint8_t)(16*high+low);
    }
    fp = fopen(argv[2], "rb");
    if (!fp)
        return 2;
    status = read_capture(fp, profile);
    if (fclose(fp))
        return 2;
    if (status == 2)
        fputs("invalid, unsupported or incomplete capture or I/O error\n", stderr);
    return status;
}
