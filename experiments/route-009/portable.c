/* One serialized guest instance. The caller pins the complete exercise,
 * whose pinned bytes already enforce unique keys across all sections.
 * It writes the roster and record buffers between calls. It may also
 * initialize the output to check that a refusal leaves it unchanged. */
#include "evidence.h"
#include "portable_policy.inc"

extern void root_begin(void);
extern void root_add(const uint8_t *p, size_t n);
extern void root_end(uint8_t dst[32]);
extern unsigned frame_count(unsigned index);

enum { KEY_BYTES = 32, KEY_COUNT = 2 * IPVX_NODES };
typedef char policy_layout[sizeof policy == 4761 ? 1 : -1];
typedef char registry_layout[sizeof(struct ipvx_registry) == 1488 ? 1 : -1];
typedef char template_layout[sizeof offsets / sizeof offsets[0] == KEY_COUNT + 2 ? 1 : -1];

static uint8_t roster[KEY_COUNT][KEY_BYTES], record[1522], answer[201];
static struct ipvx_observer observer;
static struct ipvx_registry registry;
static unsigned provisioned, active;

uintptr_t area(unsigned index)
{
    switch (index) {
    case 0: return (uintptr_t)roster;
    case 1: return (uintptr_t)record;
    case 2: return (uintptr_t)answer;
    case 3: return (uintptr_t)&observer;
    case 4: return (uintptr_t)&registry;
    default: return 0;
    }
}

unsigned measure(unsigned index)
{
    switch (index) {
    case 0: return sizeof observer;
    case 1: return sizeof policy;
    case 2: return sizeof registry;
    case 3: case 4: case 5: return frame_count(index);
    default: return 0;
    }
}

static void clear_bytes(void *ptr, size_t n)
{
    unsigned char *p = ptr;
    while (n--)
        *p++ = 0;
}

static int valid_roster(void)
{
    unsigned i, j, k;
    for (i = 0; i < KEY_COUNT; ++i) {
        for (k = 0; k < KEY_BYTES && !roster[i][k]; ++k) {}
        if (k == KEY_BYTES)
            return 0;
        for (j = 0; j < i; ++j) {
            for (k = 0; k < KEY_BYTES && roster[i][k] == roster[j][k]; ++k) {}
            if (k == KEY_BYTES)
                return 0;
        }
    }
    return 1;
}

static void add_fragment(unsigned i)
{
    size_t pos = offsets[i], end = offsets[i + 1];
    while (pos < end) {
        size_t n = end - pos;
        if (n > 512)
            n = 512;
        root_add(fragments + pos, n);
        pos += n;
    }
}

unsigned provision(void)
{
    static const uint8_t digits[] = "0123456789abcdef";
    uint8_t hex[2 * KEY_BYTES];
    uint8_t *checkpoint = registry.checkpoint;
    unsigned i, k;

    active = provisioned = 0;
    clear_bytes(&observer, sizeof observer);
    clear_bytes(&registry, sizeof registry);
    clear_bytes(answer, sizeof answer);
    if (!valid_roster())
        return IPVX_CHECK_POLICY;

    /* Hash the compact ASCII registry in order, inserting Ed25519 then
     * X25519 for each NFT. Only signing keys persist in the registry. */
    root_begin();
    for (i = 0; i < KEY_COUNT; ++i) {
        add_fragment(i);
        for (k = 0; k < KEY_BYTES; ++k) {
            uint8_t b = roster[i][k];
            hex[2 * k] = digits[b >> 4];
            hex[2 * k + 1] = digits[b & 15];
            if (i % 2 == 0)
                registry.keys[1 + i / 2][k] = b;
        }
        root_add(hex, sizeof hex);
    }
    add_fragment(KEY_COUNT);
    root_end(checkpoint + 40);

    /* u64(1), SHA-256(profile || root), root, u64(UTC), big-endian. */
    checkpoint[7] = 1;
    for (k = 0; k < sizeof timestamp; ++k)
        checkpoint[72 + k] = timestamp[k];
    for (k = 0; k < sizeof profile; ++k)
        registry.profile[k] = profile[k];
    root_begin();
    root_add(profile, sizeof profile);
    root_add(checkpoint + 40, 32);
    root_end(checkpoint + 8);
    provisioned = 1;
    return IPVX_CHECK_OK;
}

unsigned reset(unsigned node)
{
    active = 0;
    if (!provisioned || (node != 7 && node != 13))
        return IPVX_CHECK_FORMAT;
    clear_bytes(&observer, sizeof observer);
    observer.node = (uint8_t)node;
    active = 1;
    return IPVX_CHECK_OK;
}

unsigned process_record(unsigned size)
{
    if (!active || size > sizeof record)
        return IPVX_CHECK_FORMAT;
    return ipvx_checked_record(&observer, &registry, &policy, record, size, answer);
}
