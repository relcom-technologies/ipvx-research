/* Offline adapter for the trusted output of evidence_fixture.py only.
 * Buffer results on the host until the entire input has passed. */
#include "evidence.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { ROWS = 3989, FRAME_EVENTS = 3853, SIGNATURES = 10113, MAX_RECORD = 8 + 1514 };
static unsigned signatures, hashes, row;
#ifndef IPVX_EVIDENCE_TEST
static unsigned control_hashes;
#endif

int ipvx_verify(const uint8_t key[32], const uint8_t sig[64],
                const uint8_t *msg, size_t length)
{
    EVP_PKEY *public_key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, key, 32);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = public_key && ctx &&
        EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, public_key) == 1 &&
        EVP_DigestVerify(ctx, sig, 64, msg, length) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(public_key);
    if (ok) ++signatures;
    return ok;
}

int ipvx_sha256(const uint8_t *data, size_t length, uint8_t digest[32])
{
    unsigned int n = 0;
    int ok = EVP_Digest(data, length, digest, &n, EVP_sha256(), NULL) == 1 && n == 32;
    if (ok) ++hashes;
    return ok;
}

static void stop(const char *reason)
{
    fprintf(stderr, "after %u completed records: %s\n", row, reason);
    exit(EXIT_FAILURE);
}

static void read_bytes(void *dst, size_t size)
{
    if (fread(dst, 1, size, stdin) != size) stop("incomplete input");
}

static unsigned u16(const uint8_t *s)
{
    return s[0] * 256u + s[1];
}

static size_t read_record(uint8_t *record)
{
    unsigned length;
    read_bytes(record, 8);
    length = u16(record + 6);
    if (length > 1514) stop("bad frame size");
    read_bytes(record + 8, length);
    return 8 + length;
}

/* Host-only copies. The original event is always retried after both checks. */
#ifdef IPVX_EVIDENCE_PAIRS
static unsigned kinds[7], source_edits;

static void try_copy(struct ipvx_observer *obs, const struct ipvx_registry *registry,
                     const struct ipvx_policy *policy, const uint8_t *event, size_t size,
                     size_t offset, enum ipvx_check reason)
{
    uint8_t before[sizeof *obs], copy[MAX_RECORD], result[201], saved[201];
    enum ipvx_check check;
    memcpy(before, obs, sizeof before);
    memcpy(copy, event, size);
    copy[offset] ^= 1;
    memset(result, 0x5a, sizeof result);
    memcpy(saved, result, sizeof saved);
    check = ipvx_checked_record(obs, registry, policy, copy, size, result);
    if (check != reason || memcmp(before, obs, sizeof before) || memcmp(saved, result, sizeof saved)) {
        fprintf(stderr, "row %u, offset %zu, expected check %d, got %d\n",
                row + 1, offset, reason, check);
        stop("copy changed state, output or expected refusal");
    }
}

static void pair(struct ipvx_observer *obs, const struct ipvx_registry *registry,
                 const struct ipvx_policy *policy, const uint8_t *event, size_t size)
{
    uint8_t kind;
    int broadcast;
    unsigned start_hashes = hashes, start_signatures = signatures;
    if (size <= 8 + 20) stop("missing frame type");
    kind = event[8 + 20];
    if (kind < IPVX_HELLO || kind > IPVX_RECEIPT) stop("unsupported control");
    broadcast = kind == IPVX_HELLO && event[4] == IPVX_LINK_TX;
    try_copy(obs, registry, policy, event, size, size - 1, IPVX_CHECK_SIGNATURE);
    try_copy(obs, registry, policy, event, size, broadcast ? 8 + 11 : 5, IPVX_CHECK_LINK);
    if (signatures != start_signatures ||
        hashes - start_hashes != (unsigned)(kind == IPVX_CHALLENGE || kind == IPVX_CONFIRM))
        stop("unexpected provider counts on a pair");
    control_hashes += hashes - start_hashes;
    source_edits += broadcast;
    ++kinds[kind];
}
#endif

#ifdef IPVX_EVIDENCE_TEST
#ifdef NDEBUG
#error "Evidence controls require enabled assertions"
#endif
void ipvx_test_evidence(const struct ipvx_registry *, const struct ipvx_policy *,
                        const uint8_t *, size_t);
#endif

int main(void)
{
    struct ipvx_policy policy;
    struct ipvx_registry registry;
    uint8_t token[32];
    if (sizeof policy != 4761 || sizeof registry != 1488) stop("unsupported public data layout");
    read_bytes(token, sizeof token);
    read_bytes(&policy, sizeof policy);
#ifdef IPVX_EVIDENCE_TEST
    /* The controls only use the first five events from node 7. */
    {
        uint8_t prefix[2 + 5 * MAX_RECORD];
        size_t used = 2;
        unsigned i;
        read_bytes(&registry, sizeof registry);
        read_bytes(prefix, 2);
        if (u16(prefix) < 5 || u16(prefix) > 1024) stop("bad prefix count");
        for (i = 0; i < 5; ++i) used += read_record(prefix + used);
        ipvx_test_evidence(&registry, &policy, prefix, used);
        fprintf(stderr, "signed prefix controls passed\n");
    }
#else
    static uint8_t answers[ROWS][201];
    struct ipvx_observer obs;
    uint8_t count[2], event[MAX_RECORD];
    unsigned section, position, i, frames = 0, hellos = 0, sessions = 0;
    for (section = 0; section < 41; ++section) {
        read_bytes(&registry, sizeof registry);
        for (position = 0; position < 2; ++position) {
            memset(&obs, 0, sizeof obs);
            obs.node = position ? 13 : 7;
            read_bytes(count, sizeof count);
            if (!u16(count) || u16(count) > 1024) stop("bad history count");
            for (i = 0; i < u16(count); ++i) {
                size_t size = read_record(event);
                enum ipvx_check result;
                if (row >= ROWS) stop("extra record");
#ifdef IPVX_EVIDENCE_PAIRS
                if (size > 8) pair(&obs, &registry, &policy, event, size);
#endif
                result = ipvx_checked_record(&obs, &registry, &policy, event, size, answers[row]);
                if (result != IPVX_CHECK_OK) {
                    fprintf(stderr, "row %u, node %u, check %d\n", row + 1, obs.node, result);
                    stop("invalid public evidence");
                }
                frames += size > 8;
                ++row;
            }
            for (i = 0; i < 2; ++i) {
                if (obs.ports[i].hello_count > hellos) hellos = obs.ports[i].hello_count;
                if (obs.ports[i].session_count > sessions) sessions = obs.ports[i].session_count;
            }
        }
    }
    if (fgetc(stdin) != EOF || ferror(stdin)) stop("trailing bytes or read error");
    if (row != ROWS || frames != FRAME_EVENTS || signatures != SIGNATURES) stop("wrong totals");
#ifdef IPVX_EVIDENCE_PAIRS
    if (control_hashes != 721) stop("unexpected control hash total");
    fprintf(stderr, "{\"sha256_calls\":%u,\"signature\":%u,\"port\":%u,\"source\":%u,"
            "\"pairs_by_kind\":[%u,%u,%u,%u,%u,%u]}\n", control_hashes, frames, frames - source_edits,
            source_edits, kinds[1], kinds[2], kinds[3], kinds[4], kinds[5], kinds[6]);
#endif
    if (fwrite(token, 1, sizeof token, stdout) != sizeof token ||
        fwrite(answers, 1, sizeof answers, stdout) != sizeof answers || fflush(stdout))
        stop("write error");
    fprintf(stderr, "{\"records\":%u,\"frames\":%u,\"ed25519_verified\":%u,"
            "\"sha256_calls\":%u,\"observer_bytes\":%zu,\"device_bytes\":%zu,"
            "\"proofs_bytes\":%zu,\"registry_bytes\":%zu,\"policy_bytes\":%zu,"
            "\"peak_hellos_per_port\":%u,\"peak_challenges_per_port\":%u}\n",
            row, frames, signatures, hashes - control_hashes, sizeof obs, sizeof obs.device,
            sizeof obs.ports, sizeof registry, sizeof policy, hellos, sessions);
#endif
    return EXIT_SUCCESS;
}
